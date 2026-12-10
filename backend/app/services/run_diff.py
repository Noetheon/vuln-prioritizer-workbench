"""Run-to-run finding and priority diff calculation for Workbench projects."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from sqlmodel import Session, select

from app.models import (
    AnalysisRun,
    FindingDecisionEvidence,
    FindingPriority,
    FindingStatus,
    ProjectRunDiffPublic,
    RunDiffFindingPublic,
    RunDiffRunRefPublic,
    RunDiffSummaryPublic,
)

_PRIORITY_ORDER: dict[str, int] = {
    FindingPriority.LOW.value: 1,
    FindingPriority.MEDIUM.value: 2,
    FindingPriority.HIGH.value: 3,
    FindingPriority.CRITICAL.value: 4,
}

_ACTIVE_RESOLVED_STATUS = FindingStatus.RESOLVED.value


@dataclass(frozen=True, slots=True)
class RunFindingSnapshot:
    """Normalized finding state recorded for one analysis run."""

    finding_id: uuid.UUID
    cve_id: str
    dedup_key: str
    priority: str
    status: str
    risk_score: float | None
    in_kev: bool
    recommended_action: str | None


@dataclass(frozen=True, slots=True)
class ComputedRunDiff:
    """Pure in-memory diff result independent of database sessions."""

    summary: RunDiffSummaryPublic
    added: list[RunDiffFindingPublic]
    resolved: list[RunDiffFindingPublic]
    escalated: list[RunDiffFindingPublic]
    downgraded: list[RunDiffFindingPublic]


def build_project_run_diff(
    session: Session,
    *,
    base_run: AnalysisRun,
    target_run: AnalysisRun,
) -> ProjectRunDiffPublic:
    """Compute a deterministic diff between two runs belonging to the same project."""
    base_map = _load_run_snapshots(session, base_run.id)
    target_map = _load_run_snapshots(session, target_run.id)

    computed = compute_run_diff_items(
        base_snapshots=base_map,
        target_snapshots=target_map,
        base_risk_index=base_run.risk_index,
        target_risk_index=target_run.risk_index,
    )
    return ProjectRunDiffPublic(
        project_id=target_run.project_id,
        base_run=_run_ref(base_run),
        target_run=_run_ref(target_run),
        summary=computed.summary,
        added=computed.added,
        resolved=computed.resolved,
        escalated=computed.escalated,
        downgraded=computed.downgraded,
    )


def compute_run_diff_items(
    *,
    base_snapshots: dict[uuid.UUID, RunFindingSnapshot],
    target_snapshots: dict[uuid.UUID, RunFindingSnapshot],
    base_risk_index: float | None = None,
    target_risk_index: float | None = None,
) -> ComputedRunDiff:
    """Classify findings into added, resolved, escalated, downgraded, and unchanged."""
    base_active = {
        fid: snap
        for fid, snap in base_snapshots.items()
        if snap.status.lower() != _ACTIVE_RESOLVED_STATUS
    }
    target_active = {
        fid: snap
        for fid, snap in target_snapshots.items()
        if snap.status.lower() != _ACTIVE_RESOLVED_STATUS
    }

    added: list[RunDiffFindingPublic] = []
    resolved: list[RunDiffFindingPublic] = []
    escalated: list[RunDiffFindingPublic] = []
    downgraded: list[RunDiffFindingPublic] = []
    unchanged_count = 0

    all_ids = set(base_active) | set(target_active)
    for fid in all_ids:
        b = base_active.get(fid)
        t = target_active.get(fid)

        if b is None and t is not None:
            added.append(
                RunDiffFindingPublic(
                    finding_id=t.finding_id,
                    cve_id=t.cve_id,
                    dedup_key=t.dedup_key,
                    change="added",
                    target_priority=t.priority,
                    target_status=t.status,
                    target_risk_score=t.risk_score,
                    risk_score_delta=t.risk_score,
                    target_in_kev=t.in_kev,
                    recommended_action=t.recommended_action,
                )
            )
            continue

        if b is not None and t is None:
            resolved.append(
                RunDiffFindingPublic(
                    finding_id=b.finding_id,
                    cve_id=b.cve_id,
                    dedup_key=b.dedup_key,
                    change="resolved",
                    base_priority=b.priority,
                    base_status=b.status,
                    target_status=_ACTIVE_RESOLVED_STATUS,
                    base_risk_score=b.risk_score,
                    risk_score_delta=(-b.risk_score if b.risk_score is not None else None),
                    base_in_kev=b.in_kev,
                    recommended_action=b.recommended_action,
                )
            )
            continue

        assert b is not None and t is not None
        base_rank = _PRIORITY_ORDER.get(b.priority.lower(), 0)
        target_rank = _PRIORITY_ORDER.get(t.priority.lower(), 0)
        delta = (
            round(t.risk_score - b.risk_score, 3)
            if (b.risk_score is not None and t.risk_score is not None)
            else None
        )
        if target_rank > base_rank:
            escalated.append(
                RunDiffFindingPublic(
                    finding_id=t.finding_id,
                    cve_id=t.cve_id,
                    dedup_key=t.dedup_key,
                    change="escalated",
                    base_priority=b.priority,
                    target_priority=t.priority,
                    base_status=b.status,
                    target_status=t.status,
                    base_risk_score=b.risk_score,
                    target_risk_score=t.risk_score,
                    risk_score_delta=delta,
                    base_in_kev=b.in_kev,
                    target_in_kev=t.in_kev,
                    recommended_action=t.recommended_action,
                )
            )
        elif target_rank < base_rank:
            downgraded.append(
                RunDiffFindingPublic(
                    finding_id=t.finding_id,
                    cve_id=t.cve_id,
                    dedup_key=t.dedup_key,
                    change="downgraded",
                    base_priority=b.priority,
                    target_priority=t.priority,
                    base_status=b.status,
                    target_status=t.status,
                    base_risk_score=b.risk_score,
                    target_risk_score=t.risk_score,
                    risk_score_delta=delta,
                    base_in_kev=b.in_kev,
                    target_in_kev=t.in_kev,
                    recommended_action=t.recommended_action,
                )
            )
        else:
            unchanged_count += 1

    added.sort(key=_sort_key)
    resolved.sort(key=_sort_key)
    escalated.sort(key=_sort_key)
    downgraded.sort(key=_sort_key)

    base_counts = _priority_counts(base_active.values())
    target_counts = _priority_counts(target_active.values())
    base_kev = sum(1 for item in base_active.values() if item.in_kev)
    target_kev = sum(1 for item in target_active.values() if item.in_kev)
    risk_delta = (
        round(target_risk_index - base_risk_index, 3)
        if (base_risk_index is not None and target_risk_index is not None)
        else None
    )

    summary = RunDiffSummaryPublic(
        base_finding_count=len(base_active),
        target_finding_count=len(target_active),
        finding_count_delta=len(target_active) - len(base_active),
        added_count=len(added),
        resolved_count=len(resolved),
        escalated_count=len(escalated),
        downgraded_count=len(downgraded),
        unchanged_count=unchanged_count,
        base_risk_index=base_risk_index,
        target_risk_index=target_risk_index,
        risk_index_delta=risk_delta,
        base_kev_count=base_kev,
        target_kev_count=target_kev,
        kev_count_delta=target_kev - base_kev,
        base_counts_by_priority=base_counts,
        target_counts_by_priority=target_counts,
    )
    return ComputedRunDiff(
        summary=summary,
        added=added,
        resolved=resolved,
        escalated=escalated,
        downgraded=downgraded,
    )


def _load_run_snapshots(
    session: Session,
    analysis_run_id: uuid.UUID,
) -> dict[uuid.UUID, RunFindingSnapshot]:
    rows = session.exec(
        select(FindingDecisionEvidence).where(
            FindingDecisionEvidence.analysis_run_id == analysis_run_id
        )
    ).all()
    snapshots: dict[uuid.UUID, RunFindingSnapshot] = {}
    for row in rows:
        payload = row.payload_json if isinstance(row.payload_json, dict) else {}
        raw_risk = payload.get("risk_score")
        risk_score = float(raw_risk) if isinstance(raw_risk, int | float) else None
        action = payload.get("recommended_action")
        snapshots[row.finding_id] = RunFindingSnapshot(
            finding_id=row.finding_id,
            cve_id=row.cve_id,
            dedup_key=row.dedup_key,
            priority=str(row.priority).lower(),
            status=str(row.status).lower(),
            risk_score=risk_score,
            in_kev=bool(payload.get("in_kev", False)),
            recommended_action=str(action) if action else None,
        )
    return snapshots


def _run_ref(run: AnalysisRun) -> RunDiffRunRefPublic:
    return RunDiffRunRefPublic(
        id=run.id,
        input_type=run.input_type,
        filename=run.filename,
        status=run.status,
        started_at=run.started_at,
        finished_at=run.finished_at,
        risk_index=run.risk_index,
    )


def _priority_counts(items: Iterable[RunFindingSnapshot]) -> dict[str, int]:
    counts = {
        FindingPriority.CRITICAL.value: 0,
        FindingPriority.HIGH.value: 0,
        FindingPriority.MEDIUM.value: 0,
        FindingPriority.LOW.value: 0,
    }
    for item in items:
        key = item.priority.lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


def _sort_key(item: RunDiffFindingPublic) -> tuple[int, float, str, str]:
    priority = item.target_priority or item.base_priority or ""
    score = item.target_risk_score if item.target_risk_score is not None else item.base_risk_score
    return (
        -_PRIORITY_ORDER.get(priority.lower(), 0),
        -(score if score is not None else -1.0),
        item.cve_id,
        str(item.finding_id),
    )
