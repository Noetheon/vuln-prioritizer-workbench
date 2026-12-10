"""API and unit tests for GET /api/v1/projects/{project_id}/runs/diff."""

from __future__ import annotations

import uuid
from pathlib import Path

from utils.import_contracts import completed_run_payload, configure_upload_dir
from utils.workbench_env import WorkbenchApiEnv, create_project_via_api, local_api_headers

from app.services.run_diff import RunFindingSnapshot, compute_run_diff_items


def _import_cves(
    env: WorkbenchApiEnv,
    project_id: str,
    headers: dict[str, str],
    cves: list[str],
    *,
    filename: str,
) -> str:
    response = env.client.post(
        f"/api/v1/projects/{project_id}/imports",
        headers=headers,
        data={"input_type": "cve-list", "resolve_missing": "true"},
        files={"file": (filename, ("\n".join(cves) + "\n").encode(), "text/plain")},
    )
    payload = completed_run_payload(env, response, headers=headers)
    return str(payload["id"])


def test_run_diff_endpoint_detects_added_resolved_and_unchanged_cves(
    workbench_api_env: WorkbenchApiEnv, tmp_path: Path
) -> None:
    """Comparing two runs classifies added, resolved, and unchanged CVEs accurately."""
    env = workbench_api_env
    configure_upload_dir(env, tmp_path)
    headers = local_api_headers(env.client)
    project = create_project_via_api(env.client, headers)

    base_run_id = _import_cves(
        env,
        project["id"],
        headers,
        ["CVE-2021-44228", "CVE-2023-44487"],
        filename="before.txt",
    )
    target_run_id = _import_cves(
        env,
        project["id"],
        headers,
        ["CVE-2023-44487", "CVE-2024-3094"],
        filename="after.txt",
    )

    resp = env.client.get(
        f"/api/v1/projects/{project['id']}/runs/diff",
        headers=headers,
        params={"base_run_id": base_run_id, "target_run_id": target_run_id},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()

    assert body["project_id"] == project["id"]
    assert body["base_run"]["id"] == base_run_id
    assert body["target_run"]["id"] == target_run_id
    assert body["summary"]["base_finding_count"] == 2
    assert body["summary"]["target_finding_count"] == 2
    assert body["summary"]["finding_count_delta"] == 0
    assert body["summary"]["added_count"] == 1
    assert body["summary"]["resolved_count"] == 1
    assert body["summary"]["unchanged_count"] == 1
    assert [item["cve_id"] for item in body["added"]] == ["CVE-2024-3094"]
    assert [item["cve_id"] for item in body["resolved"]] == ["CVE-2021-44228"]


def test_run_diff_rejects_same_run_and_cross_project_runs(
    workbench_api_env: WorkbenchApiEnv, tmp_path: Path
) -> None:
    """Diff rejects identical base/target IDs (400) and runs from another project (404)."""
    env = workbench_api_env
    configure_upload_dir(env, tmp_path)
    headers = local_api_headers(env.client)
    p1 = create_project_via_api(env.client, headers, name="Diff Project A")
    p2 = create_project_via_api(env.client, headers, name="Diff Project B")

    run_a = _import_cves(env, p1["id"], headers, ["CVE-2021-44228"], filename="a.txt")
    run_b = _import_cves(env, p2["id"], headers, ["CVE-2023-44487"], filename="b.txt")

    same_resp = env.client.get(
        f"/api/v1/projects/{p1['id']}/runs/diff",
        headers=headers,
        params={"base_run_id": run_a, "target_run_id": run_a},
    )
    assert same_resp.status_code == 400

    cross_resp = env.client.get(
        f"/api/v1/projects/{p1['id']}/runs/diff",
        headers=headers,
        params={"base_run_id": run_a, "target_run_id": run_b},
    )
    assert cross_resp.status_code == 404


def test_compute_run_diff_items_detects_escalated_and_downgraded_priorities() -> None:
    """Priority escalations and downgrades are separated with exact score deltas."""
    f_esc = uuid.uuid4()
    f_down = uuid.uuid4()
    f_same = uuid.uuid4()
    f_added = uuid.uuid4()
    f_resolved = uuid.uuid4()

    base = {
        f_esc: RunFindingSnapshot(
            finding_id=f_esc,
            cve_id="CVE-2024-0001",
            dedup_key="k1",
            priority="medium",
            status="open",
            risk_score=40.0,
            in_kev=False,
            recommended_action="Schedule",
        ),
        f_down: RunFindingSnapshot(
            finding_id=f_down,
            cve_id="CVE-2024-0002",
            dedup_key="k2",
            priority="critical",
            status="open",
            risk_score=95.0,
            in_kev=True,
            recommended_action="Patch now",
        ),
        f_same: RunFindingSnapshot(
            finding_id=f_same,
            cve_id="CVE-2024-0003",
            dedup_key="k3",
            priority="low",
            status="open",
            risk_score=15.0,
            in_kev=False,
            recommended_action="Monitor",
        ),
        f_resolved: RunFindingSnapshot(
            finding_id=f_resolved,
            cve_id="CVE-2024-0004",
            dedup_key="k4",
            priority="high",
            status="open",
            risk_score=72.0,
            in_kev=False,
            recommended_action="Upgrade",
        ),
    }
    target = {
        f_esc: RunFindingSnapshot(
            finding_id=f_esc,
            cve_id="CVE-2024-0001",
            dedup_key="k1",
            priority="critical",
            status="open",
            risk_score=92.5,
            in_kev=True,
            recommended_action="Patch immediately",
        ),
        f_down: RunFindingSnapshot(
            finding_id=f_down,
            cve_id="CVE-2024-0002",
            dedup_key="k2",
            priority="medium",
            status="open",
            risk_score=42.0,
            in_kev=False,
            recommended_action="Review",
        ),
        f_same: RunFindingSnapshot(
            finding_id=f_same,
            cve_id="CVE-2024-0003",
            dedup_key="k3",
            priority="low",
            status="open",
            risk_score=15.0,
            in_kev=False,
            recommended_action="Monitor",
        ),
        f_added: RunFindingSnapshot(
            finding_id=f_added,
            cve_id="CVE-2024-0005",
            dedup_key="k5",
            priority="high",
            status="open",
            risk_score=78.0,
            in_kev=False,
            recommended_action="Upgrade",
        ),
    }

    diff = compute_run_diff_items(
        base_snapshots=base,
        target_snapshots=target,
        base_risk_index=55.5,
        target_risk_index=60.0,
    )
    assert diff.summary.added_count == 1
    assert diff.summary.resolved_count == 1
    assert diff.summary.escalated_count == 1
    assert diff.summary.downgraded_count == 1
    assert diff.summary.unchanged_count == 1
    assert diff.summary.risk_index_delta == 4.5
    assert diff.escalated[0].cve_id == "CVE-2024-0001"
    assert diff.escalated[0].risk_score_delta == 52.5
    assert diff.downgraded[0].cve_id == "CVE-2024-0002"
    assert diff.downgraded[0].risk_score_delta == -53.0
