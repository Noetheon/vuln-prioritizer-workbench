"""Self-contained CI triage runner for ``vpw ci-triage`` and the GitHub Action."""

from __future__ import annotations

import asyncio
import json
import mimetypes
import shutil
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sqlmodel import Session, select

from app.core.config import Settings
from app.core.db import create_db_engine
from app.core.local_actor import configured_local_actor
from app.core.local_schema_bootstrap import bootstrap_local_sqlite_schema
from app.models import (
    Finding,
    FindingDecisionEvidence,
    FindingPriority,
    FindingStatus,
    Project,
    Report,
)
from app.services.import_execution import execute_project_import_upload
from app.services.import_execution_types import (
    ImportUploadContent,
    ProjectImportUploadRequest,
)
from app.services.reports import ReportService

VexExportFormat = Literal["none", "openvex", "cyclonedx-vex", "both"]
FailOnPriority = Literal["none", "critical", "high", "kev"]

_PRIORITY_RANK: dict[str, int] = {
    FindingPriority.CRITICAL.value: 4,
    FindingPriority.HIGH.value: 3,
    FindingPriority.MEDIUM.value: 2,
    FindingPriority.LOW.value: 1,
}


@dataclass(frozen=True, slots=True)
class CiTriageOptions:
    """Validated inputs for a one-shot CI triage run."""

    input_file: Path
    input_type: str = "grype-json"
    project_name: str = "CI Triage"
    asset_context_file: Path | None = None
    vex_file: Path | None = None
    provider_snapshot_file: Path | None = None
    output_dir: Path = Path("vpw-ci-output")
    vex_format: VexExportFormat = "both"
    sarif: bool = False
    enrich_network: bool = False
    fail_on_priority: FailOnPriority = "none"
    step_summary_file: Path | None = None
    github_output_file: Path | None = None


@dataclass(frozen=True, slots=True)
class CiTriageFindingRow:
    """Compact prioritized finding row for CI summary output."""

    cve_id: str
    priority: str
    status: str
    risk_score: float | None
    in_kev: bool
    recommended_action: str | None


@dataclass(frozen=True, slots=True)
class CiTriageResult:
    """Structured result returned by :func:`run_ci_triage`."""

    project_name: str
    input_type: str
    input_filename: str
    total_findings: int
    open_findings: int
    open_critical: int
    open_high: int
    open_medium: int
    open_low: int
    open_kev: int
    risk_index: float | None
    fail_on_priority: FailOnPriority
    gate_passed: bool
    gate_reason: str
    output_dir: Path
    markdown_path: Path
    openvex_path: Path | None
    cyclonedx_vex_path: Path | None
    sarif_path: Path | None
    summary_json_path: Path
    top_findings: tuple[CiTriageFindingRow, ...]
    step_summary_markdown: str

    def to_dict(self) -> dict[str, object]:
        """Serialize the summary into a JSON-compatible dictionary."""
        return {
            "project_name": self.project_name,
            "input_type": self.input_type,
            "input_filename": self.input_filename,
            "total_findings": self.total_findings,
            "open_findings": self.open_findings,
            "open_critical": self.open_critical,
            "open_high": self.open_high,
            "open_medium": self.open_medium,
            "open_low": self.open_low,
            "open_kev": self.open_kev,
            "risk_index": self.risk_index,
            "fail_on_priority": self.fail_on_priority,
            "gate_passed": self.gate_passed,
            "gate_reason": self.gate_reason,
            "output_dir": str(self.output_dir),
            "markdown_path": str(self.markdown_path),
            "openvex_path": str(self.openvex_path) if self.openvex_path else None,
            "cyclonedx_vex_path": (
                str(self.cyclonedx_vex_path) if self.cyclonedx_vex_path else None
            ),
            "sarif_path": str(self.sarif_path) if self.sarif_path else None,
            "summary_json_path": str(self.summary_json_path),
            "top_findings": [
                {
                    "cve_id": item.cve_id,
                    "priority": item.priority,
                    "status": item.status,
                    "risk_score": item.risk_score,
                    "in_kev": item.in_kev,
                    "recommended_action": item.recommended_action,
                }
                for item in self.top_findings
            ],
        }


def run_ci_triage(options: CiTriageOptions) -> CiTriageResult:
    """Import one scanner/SBOM file into an ephemeral DB and emit CI artifacts."""
    input_path = options.input_file.expanduser().resolve()
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {options.input_file}")

    asset_path = _resolve_optional_file(options.asset_context_file, label="Asset context file")
    vex_path = _resolve_optional_file(options.vex_file, label="VEX file")
    snapshot_src = _resolve_optional_file(
        options.provider_snapshot_file,
        label="Provider snapshot file",
    )

    output_dir = options.output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="vpw-ci-triage-") as tmp:
        runtime_root = Path(tmp)
        snapshots_dir = runtime_root / "provider-snapshots"
        snapshots_dir.mkdir(parents=True, exist_ok=True)

        provider_snapshot_name: str | None = None
        locked_provider_data = False
        if snapshot_src is not None:
            provider_snapshot_name = snapshot_src.name
            shutil.copy2(snapshot_src, snapshots_dir / provider_snapshot_name)
            locked_provider_data = True

        active_settings = Settings(
            ENVIRONMENT="local",
            SQLALCHEMY_DATABASE_URI=f"sqlite:///{(runtime_root / 'workbench.db').as_posix()}",
            IMPORT_UPLOAD_DIR=str(runtime_root / "imports"),
            REPORT_DIR=str(runtime_root / "reports"),
            PROVIDER_CACHE_DIR=str(runtime_root / "provider-cache"),
            PROVIDER_SNAPSHOT_DIR=str(snapshots_dir),
        )
        active_engine = create_db_engine(active_settings)
        try:
            bootstrap_local_sqlite_schema(active_engine, active_settings)
            local_actor = configured_local_actor(active_settings)

            with Session(active_engine) as session:
                project = Project(
                    name=options.project_name.strip() or "CI Triage",
                    description="Ephemeral CI triage run",
                )
                session.add(project)
                session.commit()
                session.refresh(project)

                upload_request = ProjectImportUploadRequest(
                    input_type=options.input_type,
                    file=_read_upload(input_path),
                    asset_context_file=_read_upload(asset_path) if asset_path else None,
                    vex_file=_read_upload(vex_path) if vex_path else None,
                    provider_snapshot_file=provider_snapshot_name,
                    locked_provider_data=locked_provider_data,
                )
                with _offline_network_guard(
                    enabled=(not options.enrich_network and snapshot_src is None)
                ):
                    run = asyncio.run(
                        execute_project_import_upload(
                            project_id=project.id,
                            session=session,
                            local_actor=local_actor,
                            settings=active_settings,
                            upload=upload_request,
                        )
                    )
                session.refresh(run)

                report_service = ReportService(session=session, settings=active_settings)
                md_report = report_service.create_markdown_report(run=run, project=project)
                report_dir = active_settings.report_dir_path
                markdown_path = _copy_report_to_output(
                    md_report, output_dir / "technical-report.md", report_dir=report_dir
                )

                openvex_path: Path | None = None
                if options.vex_format in {"openvex", "both"}:
                    ov_report = report_service.create_openvex_report(run=run, project=project)
                    openvex_path = _copy_report_to_output(
                        ov_report, output_dir / "openvex.json", report_dir=report_dir
                    )

                cyclonedx_vex_path: Path | None = None
                if options.vex_format in {"cyclonedx-vex", "both"}:
                    cdx_report = report_service.create_cyclonedx_vex_report(
                        run=run, project=project
                    )
                    cyclonedx_vex_path = _copy_report_to_output(
                        cdx_report, output_dir / "vex.cdx.json", report_dir=report_dir
                    )

                sarif_path: Path | None = None
                if options.sarif:
                    sarif_report = report_service.create_sarif_report(run=run, project=project)
                    sarif_path = _copy_report_to_output(
                        sarif_report, output_dir / "results.sarif", report_dir=report_dir
                    )

                findings = list(
                    session.exec(select(Finding).where(Finding.project_id == project.id)).all()
                )
                evidences = {
                    row.finding_id: row
                    for row in session.exec(
                        select(FindingDecisionEvidence).where(
                            FindingDecisionEvidence.analysis_run_id == run.id
                        )
                    ).all()
                }
                result = _build_result(
                    options=options,
                    input_filename=input_path.name,
                    risk_index=run.risk_index,
                    findings=findings,
                    evidences=evidences,
                    output_dir=output_dir,
                    markdown_path=markdown_path,
                    openvex_path=openvex_path,
                    cyclonedx_vex_path=cyclonedx_vex_path,
                    sarif_path=sarif_path,
                )
        finally:
            active_engine.dispose()

    result.summary_json_path.write_text(
        json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if options.step_summary_file is not None:
        summary_target = options.step_summary_file.expanduser()
        summary_target.parent.mkdir(parents=True, exist_ok=True)
        with summary_target.open("a", encoding="utf-8") as handle:
            handle.write(result.step_summary_markdown)
            if not result.step_summary_markdown.endswith("\n"):
                handle.write("\n")

    if options.github_output_file is not None:
        _write_github_outputs(options.github_output_file.expanduser(), result)

    return result


def _resolve_optional_file(path: Path | None, *, label: str) -> Path | None:
    if path is None:
        return None
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"{label} not found: {path}")
    return resolved


def _read_upload(path: Path) -> ImportUploadContent:
    content_type, _ = mimetypes.guess_type(path.name)
    return ImportUploadContent(
        filename=path.name,
        content_type=content_type or "application/octet-stream",
        content=path.read_bytes(),
    )


@contextmanager
def _offline_network_guard(*, enabled: bool) -> Iterator[None]:
    """Short-circuit live HTTP provider calls during offline CI triage."""
    if not enabled:
        yield
        return
    from unittest.mock import patch

    import requests

    error = requests.exceptions.ConnectionError(
        "Offline CI triage mode: pass --enrich-network or --provider-snapshot-file to enrich."
    )
    with patch.object(requests.sessions.Session, "request", side_effect=error):
        yield


def _copy_report_to_output(report: Report, destination: Path, *, report_dir: Path) -> Path:
    raw = Path(report.path)
    source = raw if raw.is_absolute() else (report_dir / raw)
    if not source.is_file():
        raise RuntimeError(f"Generated report artifact missing on disk: {source}")
    shutil.copy2(source, destination)
    return destination


def _build_result(
    *,
    options: CiTriageOptions,
    input_filename: str,
    risk_index: float | None,
    findings: list[Finding],
    evidences: dict[uuid.UUID, FindingDecisionEvidence],
    output_dir: Path,
    markdown_path: Path,
    openvex_path: Path | None,
    cyclonedx_vex_path: Path | None,
    sarif_path: Path | None,
) -> CiTriageResult:
    rows: list[CiTriageFindingRow] = []
    open_critical = 0
    open_high = 0
    open_medium = 0
    open_low = 0
    open_kev = 0
    open_findings = 0

    for finding in findings:
        ev = evidences.get(finding.id)
        payload = ev.payload_json if ev is not None and isinstance(ev.payload_json, dict) else {}
        priority = str(ev.priority if ev is not None else FindingPriority.LOW.value).lower()
        status = (
            str(ev.status)
            if ev is not None
            else (finding.status.value if hasattr(finding.status, "value") else str(finding.status))
        ).lower()
        in_kev = bool(payload.get("in_kev", False))
        raw_risk = payload.get("risk_score")
        risk_score = float(raw_risk) if isinstance(raw_risk, int | float) else None
        recommended_action = (
            str(payload.get("recommended_action")) if payload.get("recommended_action") else None
        )
        rows.append(
            CiTriageFindingRow(
                cve_id=finding.cve_id,
                priority=priority,
                status=status,
                risk_score=risk_score,
                in_kev=in_kev,
                recommended_action=recommended_action,
            )
        )
        if status == FindingStatus.OPEN.value:
            open_findings += 1
            if priority == FindingPriority.CRITICAL.value:
                open_critical += 1
            elif priority == FindingPriority.HIGH.value:
                open_high += 1
            elif priority == FindingPriority.MEDIUM.value:
                open_medium += 1
            else:
                open_low += 1
            if in_kev:
                open_kev += 1

    rows.sort(
        key=lambda item: (
            0 if item.status == FindingStatus.OPEN.value else 1,
            -_PRIORITY_RANK.get(item.priority, 0),
            -(item.risk_score if item.risk_score is not None else -1.0),
            item.cve_id,
        )
    )
    top_findings = tuple(rows[:15])

    gate_passed, gate_reason = _evaluate_gate(
        fail_on_priority=options.fail_on_priority,
        open_critical=open_critical,
        open_high=open_high,
        open_kev=open_kev,
    )

    summary_md = _render_step_summary(
        project_name=options.project_name.strip() or "CI Triage",
        input_filename=input_filename,
        input_type=options.input_type,
        total_findings=len(findings),
        open_findings=open_findings,
        open_critical=open_critical,
        open_high=open_high,
        open_medium=open_medium,
        open_low=open_low,
        open_kev=open_kev,
        risk_index=risk_index,
        gate_passed=gate_passed,
        gate_reason=gate_reason,
        top_findings=top_findings,
    )

    return CiTriageResult(
        project_name=options.project_name.strip() or "CI Triage",
        input_type=options.input_type,
        input_filename=input_filename,
        total_findings=len(findings),
        open_findings=open_findings,
        open_critical=open_critical,
        open_high=open_high,
        open_medium=open_medium,
        open_low=open_low,
        open_kev=open_kev,
        risk_index=risk_index,
        fail_on_priority=options.fail_on_priority,
        gate_passed=gate_passed,
        gate_reason=gate_reason,
        output_dir=output_dir,
        markdown_path=markdown_path,
        openvex_path=openvex_path,
        cyclonedx_vex_path=cyclonedx_vex_path,
        sarif_path=sarif_path,
        summary_json_path=output_dir / "ci-summary.json",
        top_findings=top_findings,
        step_summary_markdown=summary_md,
    )


def _evaluate_gate(
    *,
    fail_on_priority: FailOnPriority,
    open_critical: int,
    open_high: int,
    open_kev: int,
) -> tuple[bool, str]:
    if fail_on_priority == "critical" and open_critical > 0:
        return (False, f"Gate failed: {open_critical} open Critical finding(s).")
    if fail_on_priority == "high" and (open_critical + open_high) > 0:
        return (
            False,
            f"Gate failed: {open_critical} open Critical and {open_high} open High finding(s).",
        )
    if fail_on_priority == "kev" and open_kev > 0:
        return (False, f"Gate failed: {open_kev} open CISA KEV finding(s).")
    return (True, f"Gate passed (policy: {fail_on_priority}).")


def _safe_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()


def _render_step_summary(
    *,
    project_name: str,
    input_filename: str,
    input_type: str,
    total_findings: int,
    open_findings: int,
    open_critical: int,
    open_high: int,
    open_medium: int,
    open_low: int,
    open_kev: int,
    risk_index: float | None,
    gate_passed: bool,
    gate_reason: str,
    top_findings: tuple[CiTriageFindingRow, ...],
) -> str:
    status_badge = "PASS" if gate_passed else "FAIL"
    risk_label = f"{risk_index:.1f}" if risk_index is not None else "n/a"
    lines = [
        f"## Vuln Prioritizer Workbench — CI Triage ({_safe_md_cell(project_name)})",
        "",
        f"- **Input:** `{_safe_md_cell(input_filename)}` (`{_safe_md_cell(input_type)}`)",
        f"- **Policy Gate:** **{status_badge}** — {_safe_md_cell(gate_reason)}",
        f"- **Risk Index:** `{risk_label}` | "
        f"**Total:** `{total_findings}` | **Open:** `{open_findings}`",
        "",
        "| Priority | Open Count |",
        "| --- | ---: |",
        f"| Critical | {open_critical} |",
        f"| High | {open_high} |",
        f"| Medium | {open_medium} |",
        f"| Low | {open_low} |",
        f"| CISA KEV | {open_kev} |",
        "",
    ]
    if top_findings:
        lines.extend(
            [
                "### Top Prioritized Findings",
                "",
                "| CVE | Priority | Status | Risk | KEV | Recommended Action |",
                "| --- | --- | --- | ---: | --- | --- |",
            ]
        )
        for row in top_findings:
            score = f"{row.risk_score:.1f}" if row.risk_score is not None else "-"
            kev_label = "Yes" if row.in_kev else "No"
            action = _safe_md_cell(row.recommended_action or "-")
            lines.append(
                f"| `{_safe_md_cell(row.cve_id)}` | `{row.priority.upper()}` | `{row.status}` "
                f"| {score} | {kev_label} | {action} |"
            )
        lines.append("")
    else:
        lines.append("_No findings were reported for this input._")
        lines.append("")
    return "\n".join(lines)


def _write_github_outputs(target: Path, result: CiTriageResult) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    pairs = {
        "total_findings": str(result.total_findings),
        "open_findings": str(result.open_findings),
        "open_critical": str(result.open_critical),
        "open_high": str(result.open_high),
        "open_medium": str(result.open_medium),
        "open_low": str(result.open_low),
        "open_kev": str(result.open_kev),
        "risk_index": f"{result.risk_index:.2f}" if result.risk_index is not None else "",
        "markdown_path": str(result.markdown_path),
        "openvex_path": str(result.openvex_path) if result.openvex_path else "",
        "cyclonedx_vex_path": (str(result.cyclonedx_vex_path) if result.cyclonedx_vex_path else ""),
        "sarif_path": str(result.sarif_path) if result.sarif_path else "",
        "summary_json_path": str(result.summary_json_path),
        "gate_passed": "true" if result.gate_passed else "false",
    }
    with target.open("a", encoding="utf-8") as handle:
        for key, value in pairs.items():
            clean = value.replace("\r", " ").replace("\n", " ")
            handle.write(f"{key}={clean}\n")
