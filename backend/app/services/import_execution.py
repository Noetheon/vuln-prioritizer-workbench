"""Application service for Workbench import upload execution."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlmodel import Session, col, func, select

from app.core.config import Settings
from app.core.local_actor import LocalWorkbenchActor
from app.decision_core.ledger import DecisionLedgerInvariantError
from app.decision_core.producer import (
    DecisionKernelInput,
    DecisionPersistencePlan,
    build_run_result,
)
from app.domain.engine.providers.nvd import nvd_progress_scope
from app.importers import ImporterParseError, ImporterValidationError
from app.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Finding,
    WorkflowRunKind,
    WorkflowRunStatus,
)
from app.repositories import EvidenceRepository, RunRepository, WorkflowRepository
from app.services.analysis import AnalysisService, WorkbenchAnalysisError
from app.services.decision_projection_sync import DecisionProjectionService
from app.services.decision_scope_lock import lock_project_decision_scope, project_decision_revision
from app.services.finding_lifecycle import (
    import_coverage,
    reconcile_import_observations,
    resolved_after_observation,
    resolved_finding_ids,
)
from app.services.import_execution_context import (
    _apply_persisted_project_asset_context,
    _apply_workbench_asset_context,
    _apply_workbench_vex,
    _parse_errors,
    _parsed_input_from_workbench_occurrences,
)
from app.services.import_execution_failures import (
    raise_analysis_failure as _raise_analysis_failure,
)
from app.services.import_execution_failures import (
    raise_persisted_context_failure as _raise_persisted_context_failure,
)
from app.services.import_execution_parse_failures import (
    raise_parse_failure as _raise_parse_failure,
)
from app.services.import_execution_parse_failures import (
    raise_sidecar_parse_failure as _raise_sidecar_parse_failure,
)
from app.services.import_execution_parsing import parse_prepared_upload as _parse_prepared_upload
from app.services.import_execution_persistence import _persist_workbench_occurrences
from app.services.import_execution_summary import (
    _job_payload,
    _job_status_entry,
    _record_import_audit,
)
from app.services.import_execution_types import (
    ImportUploadContent,
    ProjectImportUploadRequest,
)
from app.services.import_execution_uploads import (
    apply_stored_upload_summaries as _apply_stored_upload_summaries,
)
from app.services.import_execution_uploads import (
    mark_import_run_running as _mark_import_run_running,
)
from app.services.import_execution_uploads import (
    prepare_import_upload as _prepare_import_upload,
)
from app.services.import_execution_uploads import (
    resolve_import_run as _resolve_import_run,
)
from app.services.import_execution_uploads import (
    store_prepared_uploads as _store_prepared_uploads,
)
from app.services.import_queue_payload import import_queue_payload
from app.services.import_uploads import sanitize_parser_error_message as _sanitize_error_message
from app.services.project_policy import current_priority_policy
from app.services.risk_kpis import record_run_risk_snapshot
from app.services.risk_reduction import project_risk_index_from_projection
from app.services.sbom_import import (
    empty_import_analysis,
    empty_sbom_analysis,
    scan_prepared_sbom,
)
from app.services.workflow_execution import WorkflowExecutionContext

__all__ = [
    "ImportUploadContent",
    "ProjectImportUploadRequest",
    "execute_project_import_upload",
]


@dataclass(frozen=True, slots=True)
class _ImportFailureContext:
    session: Session
    run_repo: RunRepository
    run: AnalysisRun
    local_actor: LocalWorkbenchActor
    project_id: uuid.UUID
    job_id: str
    job_history: list[dict[str, str]]
    ignored_lines: int
    input_type: str


async def execute_project_import_upload(
    *,
    project_id: uuid.UUID,
    session: Session,
    local_actor: LocalWorkbenchActor,
    settings: Settings,
    upload: ProjectImportUploadRequest,
    defer_execution: bool = False,
    existing_run_id: uuid.UUID | None = None,
    workflow_context: WorkflowExecutionContext | None = None,
) -> AnalysisRun:
    """Securely upload, normalize, and persist one Workbench import file."""
    prepared = _prepare_import_upload(upload, settings=settings)
    run_repo = RunRepository(session)
    workflow_repo = WorkflowRepository(session)
    resolved_run = _resolve_import_run(
        run_repo=run_repo,
        project_id=project_id,
        prepared=prepared,
        existing_run_id=existing_run_id,
    )
    run = resolved_run.run
    workflow = workflow_repo.ensure_analysis_workflow(
        kind=WorkflowRunKind.IMPORT,
        analysis_run_id=run.id,
        project_id=project_id,
        title=f"Import {prepared.input_type}",
        handler="app.services.import_execution.execute_project_import_upload",
        status=_workflow_status_for_run(run.status),
        current_stage="queued",
        metadata_json={
            "input_type": prepared.input_type,
            "filename": prepared.stored_filename,
            "locked_provider_data": prepared.locked_provider_data,
        },
    )
    context = workflow_context or WorkflowExecutionContext.for_workflow(workflow_repo, workflow.id)
    if resolved_run.already_finished:
        return run

    artifacts = _store_prepared_uploads(
        settings,
        project_id=project_id,
        run_id=run.id,
        prepared=prepared,
    )
    context.stage(
        "store_uploads",
        "Managed upload artifacts stored.",
        progress_current=1,
        progress_total=6,
        details={
            "input_ref": artifacts.upload_ref,
            "asset_context_ref": artifacts.asset_context_ref,
            "vex_ref": artifacts.vex_ref,
        },
    )
    initial_result_payload = _apply_stored_upload_summaries(
        run,
        resolved_run=resolved_run,
        prepared=prepared,
        artifacts=artifacts,
    )
    context.output(result=initial_result_payload)
    if defer_execution:
        workflow_repo.set_workflow_payload(
            workflow.id,
            payload_json=import_queue_payload(upload, run_id=run.id),
            queue_name="default",
            max_retries=2,
        )
        session.commit()
        session.refresh(run)
        return run

    context.start(
        stage="parse_upload",
        message="Parsing primary import upload.",
        progress_current=2,
        progress_total=6,
    )
    job_history = _mark_import_run_running(
        run,
        job_id=resolved_run.job_id,
        job_history=resolved_run.job_history,
    )
    session.flush()
    context.begin_compute()
    failure_context = _ImportFailureContext(
        session=session,
        run_repo=run_repo,
        run=run,
        local_actor=local_actor,
        project_id=project_id,
        job_id=resolved_run.job_id,
        job_history=job_history,
        ignored_lines=prepared.ignored_lines,
        input_type=prepared.input_type,
    )

    sbom_assessment = None
    try:
        if prepared.sbom_scanner == "grype":
            parsed_upload, sbom_assessment = scan_prepared_sbom(
                prepared,
                artifacts,
                settings=settings,
                context=context,
                observed_at=run.started_at,
            )
        else:
            parsed_upload = _parse_prepared_upload(prepared)
        occurrences = parsed_upload.occurrences
        examined_targets = list(parsed_upload.parsed_input.parsed_input.examined_targets)
        context.stage(
            "parse_upload",
            "Primary import upload parsed.",
            progress_current=3,
            progress_total=6,
            details={"occurrence_count": len(occurrences)},
        )
    except (ImporterParseError, ImporterValidationError) as exc:
        parse_errors = _parse_errors(
            exc,
            filename=prepared.stored_filename,
            input_type=prepared.input_type,
        )
        context.fail(
            stage="parse_upload",
            message="Import parsing failed.",
            progress_current=2,
            progress_total=6,
            diagnostics={
                "stage": "parse_upload",
                "message": "Import parsing failed.",
                "error_type": exc.__class__.__name__,
                "parse_errors": parse_errors,
                "ignored_lines": failure_context.ignored_lines,
                "created_findings": 0,
                "updated_findings": 0,
                "import_job": _job_payload(
                    job_id=failure_context.job_id,
                    status="failed",
                    status_history=[
                        *failure_context.job_history,
                        _job_status_entry("failed"),
                    ],
                ),
            },
            terminal_code="parse_failed",
        )
        _raise_parse_failure(
            session=failure_context.session,
            run_repo=failure_context.run_repo,
            run=failure_context.run,
            local_actor=failure_context.local_actor,
            project_id=failure_context.project_id,
            job_id=failure_context.job_id,
            job_history=failure_context.job_history,
            ignored_lines=failure_context.ignored_lines,
            input_type=failure_context.input_type,
            filename=prepared.stored_filename,
            exc=exc,
        )

    asset_context_summary: dict[str, Any] | None = None
    if artifacts.asset_context_path is not None:
        try:
            context.stage(
                "asset_context_parse",
                "Applying asset context sidecar.",
                progress_current=3,
                progress_total=6,
            )
            occurrences, asset_context_summary = _apply_workbench_asset_context(
                occurrences,
                asset_context_path=artifacts.asset_context_path,
            )
        except ValueError as exc:
            sidecar_error = {
                "message": _sanitize_error_message(str(exc)),
                "filename": prepared.asset_context.stored_filename,
                "stage": "asset_context_parse",
                "error_type": exc.__class__.__name__,
            }
            context.fail(
                stage="asset_context_parse",
                message="Asset context parsing failed.",
                progress_current=3,
                progress_total=6,
                diagnostics={
                    "stage": "asset_context_parse",
                    "message": "Asset context parsing failed.",
                    "error_type": exc.__class__.__name__,
                    "asset_context_error": sidecar_error,
                    "ignored_lines": failure_context.ignored_lines,
                    "created_findings": 0,
                    "updated_findings": 0,
                    "import_job": _job_payload(
                        job_id=failure_context.job_id,
                        status="failed",
                        status_history=[
                            *failure_context.job_history,
                            _job_status_entry("failed"),
                        ],
                    ),
                },
                terminal_code="sidecar_parse_failed",
            )
            _raise_sidecar_parse_failure(
                session=failure_context.session,
                run_repo=failure_context.run_repo,
                run=failure_context.run,
                local_actor=failure_context.local_actor,
                project_id=failure_context.project_id,
                job_id=failure_context.job_id,
                job_history=failure_context.job_history,
                ignored_lines=failure_context.ignored_lines,
                input_type=failure_context.input_type,
                error_key="asset_context_error",
                response_message="Asset context parsing failed.",
                filename=prepared.asset_context.stored_filename,
                stage="asset_context_parse",
                exc=exc,
            )

    input_revision = project_decision_revision(session, project_id)
    try:
        occurrences = _apply_persisted_project_asset_context(
            occurrences,
            session=session,
            project_id=project_id,
        )
        context.checkpoint()
    except DecisionLedgerInvariantError as exc:
        public_message = "Persisted project decision context is inconsistent."
        context.fail(
            stage="persisted_asset_context",
            message=public_message,
            progress_current=3,
            progress_total=6,
            diagnostics={
                "stage": "persisted_asset_context",
                "message": public_message,
                "error_type": exc.__class__.__name__,
                "asset_context_error": {
                    "message": public_message,
                    "stage": "persisted_asset_context",
                    "error_type": exc.__class__.__name__,
                },
                "ignored_lines": failure_context.ignored_lines,
                "created_findings": 0,
                "updated_findings": 0,
            },
            terminal_code="persisted_context_invariant",
        )
        _raise_persisted_context_failure(
            session=failure_context.session,
            run_repo=failure_context.run_repo,
            run=failure_context.run,
            local_actor=failure_context.local_actor,
            project_id=failure_context.project_id,
            input_type=failure_context.input_type,
            exc=exc,
        )

    vex_summary: dict[str, Any] | None = None
    if artifacts.vex_path is not None:
        try:
            context.stage(
                "vex_parse",
                "Applying VEX sidecar.",
                progress_current=3,
                progress_total=6,
            )
            occurrences, vex_summary = _apply_workbench_vex(
                occurrences,
                vex_path=artifacts.vex_path,
            )
        except ValueError as exc:
            sidecar_error = {
                "message": _sanitize_error_message(str(exc)),
                "filename": prepared.vex.stored_filename,
                "stage": "vex_parse",
                "error_type": exc.__class__.__name__,
            }
            context.fail(
                stage="vex_parse",
                message="VEX parsing failed.",
                progress_current=3,
                progress_total=6,
                diagnostics={
                    "stage": "vex_parse",
                    "message": "VEX parsing failed.",
                    "error_type": exc.__class__.__name__,
                    "vex_error": sidecar_error,
                    "ignored_lines": failure_context.ignored_lines,
                    "created_findings": 0,
                    "updated_findings": 0,
                    "import_job": _job_payload(
                        job_id=failure_context.job_id,
                        status="failed",
                        status_history=[
                            *failure_context.job_history,
                            _job_status_entry("failed"),
                        ],
                    ),
                },
                terminal_code="sidecar_parse_failed",
            )
            _raise_sidecar_parse_failure(
                session=failure_context.session,
                run_repo=failure_context.run_repo,
                run=failure_context.run,
                local_actor=failure_context.local_actor,
                project_id=failure_context.project_id,
                job_id=failure_context.job_id,
                job_history=failure_context.job_history,
                ignored_lines=failure_context.ignored_lines,
                input_type=failure_context.input_type,
                error_key="vex_error",
                response_message="VEX parsing failed.",
                filename=prepared.vex.stored_filename,
                stage="vex_parse",
                exc=exc,
            )

    try:
        context.stage(
            "enrich_score_explain",
            "Running provider enrichment, scoring, and explanation.",
            progress_current=4,
            progress_total=6,
            details={"occurrence_count": len(occurrences)},
        )
        parsed_input = _parsed_input_from_workbench_occurrences(
            occurrences,
            input_path=artifacts.upload_path,
            input_type=prepared.input_type,
            base_parsed_input=parsed_upload.parsed_input.parsed_input,
            asset_context_summary=asset_context_summary,
            vex_summary=vex_summary,
            allow_empty=sbom_assessment is not None or bool(examined_targets),
        )
        analysis_result = (
            empty_sbom_analysis(
                input_path=artifacts.upload_path,
                assessment=sbom_assessment,
            )
            if sbom_assessment is not None and not occurrences
            else empty_import_analysis(
                input_path=artifacts.upload_path,
                input_format=prepared.input_type,
                warnings=list(parsed_input.warnings),
                total_input=parsed_input.total_rows,
            )
            if not occurrences
            else _analyze_import_with_progress(
                session=session,
                settings=settings,
                context=context,
                occurrence_count=len(occurrences),
                input_path=artifacts.upload_path,
                input_type=prepared.input_type,
                provider_snapshot_path=prepared.provider_snapshot_path,
                locked_provider_data=prepared.locked_provider_data,
                attack_source=prepared.attack_source,
                attack_mapping_path=prepared.attack_mapping_path,
                attack_metadata_path=prepared.attack_metadata_path,
                parsed_input=parsed_input,
                priority_policy=current_priority_policy(session, project_id),
            )
        )
    except ValueError as exc:
        analysis_error = {
            "message": _sanitize_error_message(str(exc)),
            "stage": "enrich_score_explain",
            "error_type": exc.__class__.__name__,
        }
        context.fail(
            stage="enrich_score_explain",
            message="Import analysis failed.",
            progress_current=4,
            progress_total=6,
            diagnostics={
                "stage": "enrich_score_explain",
                "message": "Import analysis failed.",
                "error_type": exc.__class__.__name__,
                "analysis_error": analysis_error,
                "ignored_lines": failure_context.ignored_lines,
                "created_findings": 0,
                "updated_findings": 0,
                "import_job": _job_payload(
                    job_id=failure_context.job_id,
                    status="failed",
                    status_history=[
                        *failure_context.job_history,
                        _job_status_entry("failed"),
                    ],
                ),
            },
            terminal_code="analysis_failed",
        )
        _raise_analysis_failure(
            session=failure_context.session,
            run_repo=failure_context.run_repo,
            run=failure_context.run,
            local_actor=failure_context.local_actor,
            project_id=failure_context.project_id,
            job_id=failure_context.job_id,
            job_history=failure_context.job_history,
            ignored_lines=failure_context.ignored_lines,
            input_type=failure_context.input_type,
            exc=WorkbenchAnalysisError(str(exc)),
        )
    except WorkbenchAnalysisError as exc:
        analysis_error = {
            "message": _sanitize_error_message(str(exc)),
            "stage": "enrich_score_explain",
            "error_type": exc.__class__.__name__,
        }
        context.fail(
            stage="enrich_score_explain",
            message="Import analysis failed.",
            progress_current=4,
            progress_total=6,
            diagnostics={
                "stage": "enrich_score_explain",
                "message": "Import analysis failed.",
                "error_type": exc.__class__.__name__,
                "analysis_error": analysis_error,
                "ignored_lines": failure_context.ignored_lines,
                "created_findings": 0,
                "updated_findings": 0,
                "import_job": _job_payload(
                    job_id=failure_context.job_id,
                    status="failed",
                    status_history=[
                        *failure_context.job_history,
                        _job_status_entry("failed"),
                    ],
                ),
            },
            terminal_code="analysis_failed",
        )
        _raise_analysis_failure(
            session=failure_context.session,
            run_repo=failure_context.run_repo,
            run=failure_context.run,
            local_actor=failure_context.local_actor,
            project_id=failure_context.project_id,
            job_id=failure_context.job_id,
            job_history=failure_context.job_history,
            ignored_lines=failure_context.ignored_lines,
            input_type=failure_context.input_type,
            exc=exc,
        )

    context.stage(
        "persist_findings",
        "Persisting normalized findings and occurrences.",
        progress_current=5,
        progress_total=6,
        details={"occurrence_count": len(occurrences)},
    )
    context.begin_publication()
    lock_project_decision_scope(session, project_id, expected_revision=input_revision)
    analysis_result = replace(
        analysis_result,
        provider_snapshot_id=AnalysisService(session, settings).persist_provider_snapshot(
            Path(analysis_result.provider_snapshot_file)
            if analysis_result.provider_snapshot_file is not None
            else None,
            locked_provider_data=analysis_result.locked_provider_data,
        ),
    )
    evidence_repo = EvidenceRepository(session)
    prepared_evidence_record = evidence_repo.prepare_analysis_evidence_record(
        project_id=project_id,
        analysis_run_id=run.id,
        provider_snapshot_id=analysis_result.provider_snapshot_id,
    )
    observed_at = (
        datetime.fromisoformat(sbom_assessment.observed_at)
        if sbom_assessment is not None and sbom_assessment.observed_at
        else None
    )
    previously_resolved = resolved_finding_ids(session, project_id)
    keep_resolved = resolved_after_observation(session, previously_resolved, observed_at)
    persist_summary = _persist_workbench_occurrences(
        session=session,
        project_id=project_id,
        run_id=run.id,
        occurrences=occurrences,
        analysis_result=analysis_result,
        analysis_evidence_id=prepared_evidence_record.id,
        observed_at=observed_at,
        keep_resolved_ids=keep_resolved,
    )
    reconciliation = reconcile_import_observations(
        session,
        project_id=project_id,
        run_id=run.id,
        coverage=import_coverage(
            [
                *(
                    (item.source, item.target_kind, item.target_ref, item.asset_id)
                    for item in occurrences
                ),
                *(
                    (target.source_format, target.target_kind, target.target_ref, None)
                    for target in examined_targets
                ),
            ]
        ),
        previously_resolved=previously_resolved - keep_resolved,
        run_label=(
            f"the {prepared.input_type} import of {prepared.original_filename} "
            f"(run {str(run.id)[:8]})"
        ),
        actor=local_actor.email,
        resolve_missing=prepared.resolve_missing,
        observed_at=observed_at,
    )
    persist_summary = {
        **persist_summary,
        "resolved_findings": len(reconciliation.resolved_ids),
        "reopened_findings": len(reconciliation.reopened_ids),
    }
    run.provider_snapshot_id = analysis_result.provider_snapshot_id
    finished_run = run_repo.finish_analysis_run(
        run.id,
        status=AnalysisRunStatus.SUCCEEDED,
    )
    persistence_plan = DecisionPersistencePlan.from_summary(
        analysis_evidence_id=prepared_evidence_record.id,
        ignored_lines=prepared.ignored_lines,
        analysis_result=analysis_result,
        summary=persist_summary,
    )
    decision_result = build_run_result(
        kernel_input=DecisionKernelInput(
            project_id=project_id,
            run=finished_run,
            prepared=prepared,
            artifacts=artifacts,
            analysis_result=analysis_result,
            asset_context_summary=asset_context_summary,
            vex_summary=vex_summary,
            sbom_assessment=sbom_assessment,
        ),
        persistence_plan=persistence_plan,
    )
    evidence_record = evidence_repo.upsert_analysis_evidence(
        project_id=project_id,
        analysis_run_id=finished_run.id,
        provider_snapshot_id=analysis_result.provider_snapshot_id,
        evidence=decision_result.analysis_evidence,
    )
    if decision_result.finding_evidence:
        evidence_repo.replace_finding_decision_evidence(
            analysis_evidence_id=evidence_record.id,
            project_id=project_id,
            analysis_run_id=finished_run.id,
            evidence_items=decision_result.finding_evidence,
        )
    project_finding_count = int(
        session.exec(
            select(func.count()).select_from(Finding).where(col(Finding.project_id) == project_id)
        ).one()
    )
    # The decision graph already ranked every finding when this run covers the
    # whole project. Force the heavier project-wide convergence only when older
    # findings sit outside the run; existing waivers still trigger the normal
    # synchronization path regardless of this flag.
    DecisionProjectionService(session).sync_project_waivers(
        project_id,
        force=project_finding_count > int(persist_summary.get("finding_count") or 0),
    )
    session.flush()
    finished_run.risk_index = project_risk_index_from_projection(session, project_id)
    record_run_risk_snapshot(session, finished_run)
    context.succeed(
        stage="succeeded",
        message="Import workflow succeeded.",
        progress_current=6,
        progress_total=6,
        result=decision_result.workflow_result.to_jsonable(),
        diagnostics={},
        details=decision_result.workflow_details,
    )
    _record_import_audit(
        session,
        local_actor=local_actor,
        project_id=project_id,
        run_id=finished_run.id,
        status="success",
        stage="succeeded",
        input_type=prepared.input_type,
    )
    session.commit()
    return finished_run


def _workflow_status_for_run(status: AnalysisRunStatus | str) -> WorkflowRunStatus:
    normalized = AnalysisRunStatus(status)
    if normalized == AnalysisRunStatus.FAILED:
        return WorkflowRunStatus.FAILED
    if normalized == AnalysisRunStatus.CANCELLED:
        return WorkflowRunStatus.CANCELLED
    if normalized == AnalysisRunStatus.COMPLETED_WITH_ERRORS:
        return WorkflowRunStatus.COMPLETED_WITH_ERRORS
    if normalized in {AnalysisRunStatus.SUCCEEDED, AnalysisRunStatus.COMPLETED}:
        return WorkflowRunStatus.SUCCEEDED
    if normalized == AnalysisRunStatus.RUNNING:
        return WorkflowRunStatus.RUNNING
    return WorkflowRunStatus.PENDING


def _analyze_import_with_progress(
    *,
    session: Session,
    settings: Settings,
    context: Any,
    occurrence_count: int,
    input_path: Path,
    input_type: str,
    provider_snapshot_path: Path | None,
    locked_provider_data: bool,
    attack_source: str,
    attack_mapping_path: Path | None,
    attack_metadata_path: Path | None,
    parsed_input: Any,
    priority_policy: Any,
) -> Any:
    """Run import analysis while surfacing NVD batch progress on the workflow."""

    def _emit_nvd_progress(done: int, total: int, has_api_key: bool) -> None:
        if not has_api_key and total >= 10:
            est_minutes = max(1, round(((total - done) * 6) / 60))
            hint = (
                f" (~{est_minutes} min remaining without NVD_API_KEY; "
                "set NVD_API_KEY for 10x faster imports)"
                if done < total
                else ""
            )
            message = f"Enriching CVEs via NVD ({done}/{total}){hint}."
        else:
            message = f"Enriching CVEs via NVD ({done}/{total})."
        context.stage(
            "enrich_score_explain",
            message,
            progress_current=4,
            progress_total=6,
            details={
                "occurrence_count": occurrence_count,
                "nvd_fetched": done,
                "nvd_total": total,
                "nvd_api_key_configured": has_api_key,
            },
        )

    with nvd_progress_scope(_emit_nvd_progress):
        return AnalysisService(session, settings).analyze_import(
            input_path=input_path,
            input_type=input_type,
            asset_context_file=None,
            provider_snapshot_file=provider_snapshot_path,
            locked_provider_data=locked_provider_data,
            attack_source=attack_source,
            attack_mapping_file=attack_mapping_path,
            attack_technique_metadata_file=attack_metadata_path,
            vex_files=[],
            parsed_input=parsed_input,
            persist_snapshot=False,
            priority_policy=priority_policy,
        )
