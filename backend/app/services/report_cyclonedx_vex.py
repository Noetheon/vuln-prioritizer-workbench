"""CycloneDX 1.6 VEX rendering for Workbench report payloads."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from app.services.report_contracts import ANALYSIS_RESULT_SCHEMA_VERSION
from app.services.report_models import MarkdownReportFinding, MarkdownReportPayload

CYCLONEDX_VEX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CYCLONEDX_VEX_SPEC_VERSION = "1.6"
_OPENVEX_TO_CYCLONEDX_JUSTIFICATION: dict[str, str] = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
_CYCLONEDX_VALID_JUSTIFICATIONS = frozenset(_OPENVEX_TO_CYCLONEDX_JUSTIFICATION.values())


def render_cyclonedx_vex_report(payload: MarkdownReportPayload) -> dict[str, Any]:
    """Render a deterministic CycloneDX 1.6 VEX document from a report payload."""
    generated_at = _iso_utc(payload.generated_at)
    serial_seed = (
        f"https://vuln-prioritizer-workbench.local/cyclonedx-vex/"
        f"{payload.project_id}/{payload.run_id}"
    )
    serial_number = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)}"

    vulnerabilities = [
        _build_vulnerability(finding, payload=payload, fallback_ts=generated_at)
        for finding in payload.findings
    ]
    vulnerabilities.sort(
        key=lambda item: (
            str(item["id"]),
            str(item["affects"][0]["ref"]) if item["affects"] else "",
            str(item["analysis"]["state"]),
        )
    )
    return {
        "$schema": CYCLONEDX_VEX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_VEX_SPEC_VERSION,
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "vuln-prioritizer-workbench",
                        "version": ANALYSIS_RESULT_SCHEMA_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": payload.project_name,
                "bom-ref": f"project:{payload.project_id}",
            },
        },
        "vulnerabilities": vulnerabilities,
    }


def _build_vulnerability(
    finding: MarkdownReportFinding,
    *,
    payload: MarkdownReportPayload,
    fallback_ts: str,
) -> dict[str, Any]:
    updated_ts = _iso_utc(finding.updated_at) if finding.updated_at is not None else fallback_ts
    source: dict[str, str] = (
        {
            "name": "NVD",
            "url": f"https://nvd.nist.gov/vuln/detail/{finding.cve_id}",
        }
        if finding.cve_id.upper().startswith("CVE-")
        else {"name": "Vuln Prioritizer Workbench"}
    )

    normalized_status = finding.status.strip().lower()
    summary_note = _first_non_empty(finding.decision_statement, finding.rationale)
    analysis: dict[str, Any] = {"lastUpdated": updated_ts}

    if normalized_status in {"resolved", "fixed"}:
        analysis["state"] = "resolved"
        analysis["detail"] = "Marked fixed/resolved in Vuln Prioritizer Workbench."
    elif normalized_status == "false_positive":
        analysis["state"] = "false_positive"
        justification = _extract_justification(finding)
        if justification is not None:
            analysis["justification"] = justification
        analysis["detail"] = summary_note or "Marked false positive in Vuln Prioritizer Workbench."
    elif normalized_status == "suppressed" or finding.suppressed_by_vex:
        analysis["state"] = "not_affected"
        justification = _extract_justification(finding)
        if justification is not None:
            analysis["justification"] = justification
        analysis["detail"] = (
            summary_note
            or "Marked not affected or suppressed by triage/VEX in Vuln Prioritizer Workbench."
        )
    elif normalized_status in {"in_review", "under_investigation"} or finding.under_investigation:
        analysis["state"] = "in_triage"
        analysis["detail"] = summary_note or "Under investigation in Vuln Prioritizer Workbench."
    elif normalized_status in {"accepted", "waived"} or finding.waived:
        analysis["state"] = "exploitable"
        analysis["response"] = ["will_not_fix"]
        analysis["detail"] = (
            f"Risk accepted in Vuln Prioritizer Workbench. {summary_note}".strip()
            if summary_note
            else "Risk accepted under active waiver in Vuln Prioritizer Workbench."
        )
    else:
        analysis["state"] = "exploitable"
        action_text = _first_non_empty(finding.recommended_action, summary_note)
        no_fix = (
            isinstance(action_text, str) and "no fixed version was captured" in action_text.lower()
        )
        analysis["response"] = ["workaround_available"] if no_fix else ["update"]
        analysis["detail"] = action_text or (
            f"Prioritized as {finding.priority} in Vuln Prioritizer Workbench; "
            "remediate or mitigate affected component."
        )

    return {
        "id": finding.cve_id,
        "source": source,
        "analysis": analysis,
        "affects": [{"ref": _affect_ref(finding, project_id=payload.project_id)}],
    }


def _affect_ref(finding: MarkdownReportFinding, *, project_id: str) -> str:
    purl = _first_non_empty(finding.component_purl)
    if purl:
        return purl
    component = _first_non_empty(finding.component)
    if component:
        return f"pkg:generic/{quote(component, safe='/@.-_')}"
    asset_ref = _first_non_empty(finding.asset_key, finding.asset)
    if asset_ref:
        return f"urn:vpw:asset:{quote(asset_ref, safe='/:@.-_')}"
    return f"project:{project_id}"


def _extract_justification(finding: MarkdownReportFinding) -> str | None:
    for container in (finding.evidence, finding.explanation):
        raw = container.get("vex_justification") or container.get("justification")
        if isinstance(raw, str):
            normalized = raw.strip().lower()
            if normalized in _CYCLONEDX_VALID_JUSTIFICATIONS:
                return normalized
            mapped = _OPENVEX_TO_CYCLONEDX_JUSTIFICATION.get(normalized)
            if mapped is not None:
                return mapped
    return None


def _first_non_empty(*values: str | None) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _iso_utc(value: datetime) -> str:
    dt = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
