"""Unit and API contract tests for OpenVEX v0.2.0 report export."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

from utils.import_contracts import completed_run_payload, configure_upload_dir, drain_workflow_queue
from utils.workbench_contracts import _configure_report_dir
from utils.workbench_env import WorkbenchApiEnv, create_project_via_api, local_api_headers

from app.services.report_contracts import (
    REPORT_CONTENT_TYPE_OPENVEX,
    REPORT_FILENAME_OPENVEX,
    REPORT_KIND_OPENVEX,
)
from app.services.report_models import MarkdownReportFinding, MarkdownReportPayload
from app.services.report_openvex import OPENVEX_CONTEXT, render_openvex_report


def _sample_finding(
    *,
    cve_id: str,
    status: str,
    component: str = "urllib3@2.0.0",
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
    )


def test_render_openvex_report_maps_all_triage_statuses_deterministically() -> None:
    generated_at = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)
    payload = MarkdownReportPayload(
        generated_at=generated_at,
        project_id="proj-1",
        project_name="Demo Project",
        run_id="run-1",
        run_status="completed",
        input_type="project_state",
        filename="project-state",
        summary={"total_findings": 5},
        provider_snapshot=None,
        findings=(
            _sample_finding(cve_id="CVE-2026-0005", status="open"),
            _sample_finding(
                cve_id="CVE-2026-0001",
                status="resolved",
                decision_statement="Upgraded in PR 770.",
            ),
            _sample_finding(
                cve_id="CVE-2026-0002",
                status="false_positive",
                evidence={"vex_justification": "vulnerable_code_not_in_execute_path"},
                decision_statement="Code path unused.",
            ),
            _sample_finding(
                cve_id="CVE-2026-0003",
                status="in_review",
                decision_statement="Checking reachability.",
            ),
            _sample_finding(
                cve_id="CVE-2026-0004",
                status="accepted",
                waived=True,
                decision_statement="Mitigated via WAF.",
            ),
        ),
    )

    doc = render_openvex_report(payload)
    assert doc["@context"] == OPENVEX_CONTEXT
    assert doc["version"] == 1
    assert doc["timestamp"] == "2026-12-09T12:00:00Z"
    assert [s["vulnerability"]["name"] for s in doc["statements"]] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0003",
        "CVE-2026-0004",
        "CVE-2026-0005",
    ]

    by_cve = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert by_cve["CVE-2026-0001"]["status"] == "fixed"
    assert (
        by_cve["CVE-2026-0001"]["status_notes"]
        == "Marked fixed/resolved in Vuln Prioritizer Workbench."
    )
    assert by_cve["CVE-2026-0001"]["products"] == [
        {
            "@id": "urn:vpw:asset:service:vpw-api",
            "subcomponents": [{"@id": "pkg:pypi/urllib3@2.0.0"}],
        }
    ]

    assert by_cve["CVE-2026-0002"]["status"] == "not_affected"
    assert by_cve["CVE-2026-0002"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert by_cve["CVE-2026-0002"]["impact_statement"] == "Code path unused."

    assert by_cve["CVE-2026-0003"]["status"] == "under_investigation"
    assert by_cve["CVE-2026-0003"]["status_notes"] == "Checking reachability."

    assert by_cve["CVE-2026-0004"]["status"] == "affected"
    assert "Risk accepted" in by_cve["CVE-2026-0004"]["action_statement"]
    assert "Mitigated via WAF." in by_cve["CVE-2026-0004"]["action_statement"]

    assert by_cve["CVE-2026-0005"]["status"] == "affected"
    assert by_cve["CVE-2026-0005"]["action_statement"] == "Upgrade urllib3 to 2.6.0."


def test_openvex_state_report_job_creates_and_downloads_valid_document(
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
        json={"format": "openvex"},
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
    assert report["format"] == "openvex"
    assert report["kind"] == REPORT_KIND_OPENVEX
    assert report["filename"] == REPORT_FILENAME_OPENVEX
    assert report["content_type"] == REPORT_CONTENT_TYPE_OPENVEX
    assert report["metadata_json"]["statement_count"] >= 1

    download = workbench_api_env.client.get(
        f"/api/v1/reports/{report_id}/download",
        headers=headers,
    )
    assert download.status_code == 200
    doc = json.loads(download.content.decode("utf-8"))
    assert doc["@context"] == OPENVEX_CONTEXT
    assert any(s["vulnerability"]["name"] == "CVE-2024-3094" for s in doc["statements"])
    assert uuid.UUID(report["analysis_run_id"])
