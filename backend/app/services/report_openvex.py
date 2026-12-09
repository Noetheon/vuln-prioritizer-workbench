"""OpenVEX v0.2.0 rendering for Workbench report payloads."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from app.services.report_contracts import ANALYSIS_RESULT_SCHEMA_VERSION
from app.services.report_models import MarkdownReportFinding, MarkdownReportPayload

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_AUTHOR = "Vuln Prioritizer Workbench"
OPENVEX_VALID_JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)


def render_openvex_report(payload: MarkdownReportPayload) -> dict[str, Any]:
    """Render a deterministic OpenVEX v0.2.0 document from a report payload."""
    generated_at = _iso_utc(payload.generated_at)
    statements = [
        _build_statement(finding, payload=payload, fallback_ts=generated_at)
        for finding in payload.findings
    ]
    statements.sort(
        key=lambda item: (
            str(item["vulnerability"]["name"]),
            str(item["products"][0]["@id"]) if item["products"] else "",
            str(
                item["products"][0]["subcomponents"][0]["@id"]
                if item["products"] and item["products"][0].get("subcomponents")
                else ""
            ),
            str(item["status"]),
        )
    )
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": f"https://vuln-prioritizer-workbench.local/openvex/{payload.project_id}/{payload.run_id}",
        "author": OPENVEX_AUTHOR,
        "timestamp": generated_at,
        "version": 1,
        "tooling": f"vuln-prioritizer-workbench/{ANALYSIS_RESULT_SCHEMA_VERSION}",
        "statements": statements,
    }


def _build_statement(
    finding: MarkdownReportFinding,
    *,
    payload: MarkdownReportPayload,
    fallback_ts: str,
) -> dict[str, Any]:
    timestamp = (
        _iso_utc(finding.updated_at or payload.generated_at) if finding.updated_at else fallback_ts
    )
    vulnerability: dict[str, Any] = {"name": finding.cve_id}
    if finding.cve_id.upper().startswith("CVE-"):
        vulnerability["@id"] = f"https://nvd.nist.gov/vuln/detail/{finding.cve_id}"

    statement: dict[str, Any] = {
        "vulnerability": vulnerability,
        "timestamp": timestamp,
        "products": [_build_product(finding, project_id=payload.project_id)],
    }

    normalized_status = finding.status.strip().lower()
    summary_note = _first_non_empty(finding.decision_statement, finding.rationale)

    if normalized_status in {"resolved", "fixed"}:
        statement["status"] = "fixed"
        statement["status_notes"] = (
            summary_note or "Marked fixed/resolved in Vuln Prioritizer Workbench."
        )
    elif normalized_status in {"false_positive", "suppressed"} or finding.suppressed_by_vex:
        statement["status"] = "not_affected"
        justification = _extract_vex_justification(finding)
        if justification is not None:
            statement["justification"] = justification
        statement["impact_statement"] = (
            summary_note
            or "Marked not affected or suppressed by triage/VEX in Vuln Prioritizer Workbench."
        )
    elif normalized_status in {"in_review", "under_investigation"} or finding.under_investigation:
        statement["status"] = "under_investigation"
        statement["status_notes"] = (
            summary_note or "Under investigation in Vuln Prioritizer Workbench."
        )
    elif normalized_status in {"accepted", "waived"} or finding.waived:
        statement["status"] = "affected"
        statement["action_statement"] = (
            f"Risk accepted in Vuln Prioritizer Workbench. {summary_note}".strip()
            if summary_note
            else "Risk accepted under active waiver in Vuln Prioritizer Workbench."
        )
        statement["action_statement_timestamp"] = timestamp
    else:
        statement["status"] = "affected"
        statement["action_statement"] = _first_non_empty(
            finding.recommended_action, summary_note
        ) or (
            f"Prioritized as {finding.priority} in Vuln Prioritizer Workbench; "
            "remediate or mitigate affected component."
        )
        statement["action_statement_timestamp"] = timestamp

    return statement


def _build_product(finding: MarkdownReportFinding, *, project_id: str) -> dict[str, Any]:
    asset_ref = _first_non_empty(finding.asset_key, finding.asset)
    purl = _first_non_empty(finding.component_purl)
    component = _first_non_empty(finding.component)

    if asset_ref and purl:
        return {
            "@id": f"urn:vpw:asset:{quote(asset_ref, safe='/:@.-_')}",
            "subcomponents": [{"@id": purl}],
        }
    if purl:
        return {"@id": purl}
    if asset_ref and component:
        return {
            "@id": f"urn:vpw:asset:{quote(asset_ref, safe='/:@.-_')}",
            "subcomponents": [{"@id": f"pkg:generic/{quote(component, safe='/@.-_')}"}],
        }
    if component:
        return {"@id": f"pkg:generic/{quote(component, safe='/@.-_')}"}
    if asset_ref:
        return {"@id": f"urn:vpw:asset:{quote(asset_ref, safe='/:@.-_')}"}
    return {"@id": f"urn:vpw:project:{project_id}"}


def _extract_vex_justification(finding: MarkdownReportFinding) -> str | None:
    for container in (finding.evidence, finding.explanation):
        raw = container.get("vex_justification") or container.get("justification")
        if isinstance(raw, str):
            normalized = raw.strip().lower()
            if normalized in OPENVEX_VALID_JUSTIFICATIONS:
                return normalized
    return None


def _first_non_empty(*values: str | None) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _iso_utc(value: datetime) -> str:
    dt = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
