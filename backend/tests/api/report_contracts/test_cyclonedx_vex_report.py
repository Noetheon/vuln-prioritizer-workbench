"""Unit and API contract tests for CycloneDX 1.6 VEX report export."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from utils.import_contracts import completed_run_payload, configure_upload_dir, drain_workflow_queue
from utils.workbench_contracts import _configure_report_dir
from utils.workbench_env import WorkbenchApiEnv, create_project_via_api, local_api_headers

from app.services.report_contracts import (
    REPORT_CONTENT_TYPE_CYCLONEDX_VEX,
    REPORT_FILENAME_CYCLONEDX_VEX,
    REPORT_KIND_CYCLONEDX_VEX,
)
from app.services.report_cyclonedx_vex import (
    CYCLONEDX_VEX_SCHEMA,
    CYCLONEDX_VEX_SPEC_VERSION,
    render_cyclonedx_vex_report,
)
from app.services.report_models import MarkdownReportFinding, MarkdownReportPayload


def _finding(
    *,
    cve_id: str,
    status: str,
    component: str | None = "urllib3@2.0.0",
    component_purl: str | None = "pkg:pypi/urllib3@2.0.0",
    asset: str | None = "vpw-api",
    asset_key: str | None = "service:vpw-api",
    rationale: str | None = "Context rationale.",
    recommended_action: str | None = "Upgrade urllib3 to 2.6.0.",
    decision_statement: str | None = None,
    suppressed_by_vex: bool = False,
    under_investigation: bool = False,
    waived: bool = False,
    evidence: dict[str, object] | None = None,
    updated_at: datetime | None = None,
) -> MarkdownReportFinding:
    return MarkdownReportFinding(
        operational_rank=1,
        cve_id=cve_id,
        priority="High",
        status=status,
        risk_score=72.5,
        epss=0.45,
        cvss_base_score=8.1,
        in_kev=False,
        asset=asset,
        asset_key=asset_key,
        component=component,
        component_purl=component_purl,
        rationale=rationale,
        recommended_action=recommended_action,
        decision_statement=decision_statement,
        data_quality_confidence="high",
        suppressed_by_vex=suppressed_by_vex,
        under_investigation=under_investigation,
        waived=waived,
        evidence=dict(evidence or {}),
        updated_at=updated_at,
    )


def test_render_cyclonedx_vex_maps_all_states_justifications_and_fallbacks() -> None:
    plus_two = timezone(timedelta(hours=2))
    generated_at = datetime(2026, 12, 10, 14, 0, 0, tzinfo=plus_two)
    updated_at = datetime(2026, 12, 10, 15, 0, 0, tzinfo=plus_two)
    payload = MarkdownReportPayload(
        generated_at=generated_at,
        project_id="proj-cdx",
        project_name="VPW Demo",
        run_id="run-cdx",
        run_status="completed",
        input_type="project_state",
        filename="project-state",
        summary={"total_findings": 7},
        provider_snapshot=None,
        findings=(
            _finding(cve_id="CVE-2026-0001", status="resolved", decision_statement="Old review."),
            _finding(
                cve_id="CVE-2026-0002",
                status="false_positive",
                evidence={"vex_justification": "vulnerable_code_not_in_execute_path"},
                decision_statement="Unreachable code path.",
            ),
            _finding(
                cve_id="CVE-2026-0003",
                status="suppressed",
                evidence={"justification": "protected_by_mitigating_control"},
                component_purl=None,
                component="pkg-b@1.0",
            ),
            _finding(
                cve_id="CVE-2026-0004",
                status="in_review",
                component_purl=None,
                component=None,
                decision_statement="Checking reachability.",
            ),
            _finding(
                cve_id="CVE-2026-0005",
                status="open",
                waived=True,
                decision_statement="Waived via WAF.",
                updated_at=updated_at,
            ),
            _finding(
                cve_id="CVE-2026-0006",
                status="open",
                recommended_action="Mitigate component; no fixed version was captured.",
            ),
            _finding(
                cve_id="GHSA-1111-2222-3333",
                status="open",
                asset=None,
                asset_key=None,
                component=None,
                component_purl=None,
                evidence={"justification": "unknown_val"},
            ),
        ),
    )

    doc = render_cyclonedx_vex_report(payload)
    assert doc["$schema"] == CYCLONEDX_VEX_SCHEMA
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == CYCLONEDX_VEX_SPEC_VERSION
    assert doc["serialNumber"].startswith("urn:uuid:")
    assert doc["metadata"]["timestamp"] == "2026-12-10T12:00:00Z"

    by_id = {item["id"]: item for item in doc["vulnerabilities"]}
    assert by_id["CVE-2026-0001"]["analysis"]["state"] == "resolved"
    assert by_id["CVE-2026-0001"]["analysis"]["detail"] == (
        "Marked fixed/resolved in Vuln Prioritizer Workbench."
    )
    assert by_id["CVE-2026-0002"]["analysis"]["state"] == "false_positive"
    assert by_id["CVE-2026-0002"]["analysis"]["justification"] == "code_not_reachable"
    assert by_id["CVE-2026-0003"]["analysis"]["state"] == "not_affected"
    assert by_id["CVE-2026-0003"]["analysis"]["justification"] == "protected_by_mitigating_control"
    assert by_id["CVE-2026-0003"]["affects"] == [{"ref": "pkg:generic/pkg-b@1.0"}]
    assert by_id["CVE-2026-0004"]["analysis"]["state"] == "in_triage"
    assert by_id["CVE-2026-0004"]["affects"] == [{"ref": "urn:vpw:asset:service:vpw-api"}]
    assert by_id["CVE-2026-0005"]["analysis"]["state"] == "exploitable"
    assert by_id["CVE-2026-0005"]["analysis"]["response"] == ["will_not_fix"]
    assert by_id["CVE-2026-0005"]["analysis"]["lastUpdated"] == "2026-12-10T13:00:00Z"
    assert by_id["CVE-2026-0006"]["analysis"]["response"] == ["workaround_available"]
    assert by_id["GHSA-1111-2222-3333"]["source"] == {"name": "Vuln Prioritizer Workbench"}
    assert by_id["GHSA-1111-2222-3333"]["affects"] == [{"ref": "project:proj-cdx"}]
    assert by_id["GHSA-1111-2222-3333"]["analysis"]["response"] == ["update"]


def test_cyclonedx_vex_state_report_job_creates_and_downloads_valid_document(
    workbench_api_env: WorkbenchApiEnv,
    tmp_path: Path,
) -> None:
    configure_upload_dir(workbench_api_env, tmp_path)
    _configure_report_dir(workbench_api_env, tmp_path)
    headers = local_api_headers(workbench_api_env.client)
    project = create_project_via_api(workbench_api_env.client, headers)
    project_id = project["id"]

    imp = workbench_api_env.client.post(
        f"/api/v1/projects/{project_id}/imports",
        headers=headers,
        files={"file": ("cves.txt", b"CVE-2024-3094\n", "text/plain")},
        data={"input_type": "cve-list"},
    )
    completed_run_payload(workbench_api_env, imp, headers=headers)

    job = workbench_api_env.client.post(
        f"/api/v1/projects/{project_id}/state-report-jobs",
        headers=headers,
        json={"format": "cyclonedx-vex"},
    )
    assert job.status_code in {200, 202}, job.text
    drain_workflow_queue(workbench_api_env)

    wf = workbench_api_env.client.get(f"/api/v1/workflows/{job.json()['id']}", headers=headers)
    assert wf.status_code == 200, wf.text
    workflow = wf.json()
    assert workflow["status"] == "succeeded", workflow

    report_id = workflow["report_id"]
    run_id = workflow["analysis_run_id"]
    meta = workbench_api_env.client.get(f"/api/v1/runs/{run_id}/reports", headers=headers)
    assert meta.status_code == 200, meta.text
    report = next(item for item in meta.json()["data"] if item["id"] == report_id)
    assert report["format"] == "cyclonedx-vex"
    assert report["kind"] == REPORT_KIND_CYCLONEDX_VEX
    assert report["filename"] == REPORT_FILENAME_CYCLONEDX_VEX
    assert report["content_type"] == REPORT_CONTENT_TYPE_CYCLONEDX_VEX
    assert report["metadata_json"]["cyclonedx_spec_version"] == CYCLONEDX_VEX_SPEC_VERSION
    assert report["metadata_json"]["vulnerability_count"] >= 1

    download = workbench_api_env.client.get(
        f"/api/v1/reports/{report_id}/download",
        headers=headers,
    )
    assert download.status_code == 200
    doc = json.loads(download.content.decode("utf-8"))
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == CYCLONEDX_VEX_SPEC_VERSION
    assert any(item["id"] == "CVE-2024-3094" for item in doc["vulnerabilities"])
    assert uuid.UUID(report["analysis_run_id"])
