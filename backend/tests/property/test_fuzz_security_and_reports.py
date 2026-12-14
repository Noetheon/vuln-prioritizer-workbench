"""Property-based fuzzing tests for security sanitization, importers, and report renderers."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.domain.engine.services.remediation import _adapt_guidance_without_fix
from app.importers import ImporterError, ImporterParseError, build_importer_registry
from app.services.report_cyclonedx_vex import (
    CYCLONEDX_VEX_SPEC_VERSION,
    render_cyclonedx_vex_report,
)
from app.services.report_formatting import safe_inline
from app.services.report_markdown import render_markdown_report
from app.services.report_models import MarkdownReportFinding, MarkdownReportPayload
from app.services.report_openvex import OPENVEX_CONTEXT, render_openvex_report
from app.services.risk_reduction import _has_no_known_fix

FUZZ_SETTINGS = settings(
    deadline=None,
    derandomize=True,
    max_examples=80,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

_REGISTRY = build_importer_registry()
_ALL_INPUT_TYPES = _REGISTRY.list_input_types()
_STATUS_STRATEGY = st.sampled_from(
    [
        "open",
        "in_review",
        "under_investigation",
        "remediating",
        "accepted",
        "waived",
        "resolved",
        "fixed",
        "false_positive",
        "suppressed",
    ]
)
_PRIORITY_STRATEGY = st.sampled_from(["Critical", "High", "Medium", "Low"])
_SAFE_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)),
    max_size=120,
)


@pytest.mark.property
@FUZZ_SETTINGS
@given(raw=_SAFE_TEXT)
def test_fuzz_safe_inline_blocks_html_tags_and_never_double_escapes_ampersands(raw: str) -> None:
    result = safe_inline(raw)
    assert "<" not in result
    assert ">" not in result
    assert "\n" not in result
    assert "\r" not in result
    if "&amp;" not in raw:
        assert "&amp;" not in result


@pytest.mark.property
@FUZZ_SETTINGS
@given(
    status=_STATUS_STRATEGY,
    priority=_PRIORITY_STRATEGY,
    cve_num=st.integers(min_value=1000, max_value=99999),
    asset=st.one_of(st.none(), _SAFE_TEXT),
    component=st.one_of(st.none(), _SAFE_TEXT),
    purl=st.one_of(st.none(), _SAFE_TEXT),
    rationale=st.one_of(st.none(), _SAFE_TEXT),
    action=st.one_of(st.none(), _SAFE_TEXT),
    naive_ts=st.booleans(),
)
def test_fuzz_openvex_renderer_enforces_spec_invariants(
    status: str,
    priority: str,
    cve_num: int,
    asset: str | None,
    component: str | None,
    purl: str | None,
    rationale: str | None,
    action: str | None,
    naive_ts: bool,
) -> None:
    ts = (
        datetime(2026, 12, 10, 10, 0, 0)
        if naive_ts
        else datetime(2026, 12, 10, 10, 0, 0, tzinfo=UTC)
    )
    finding = MarkdownReportFinding(
        operational_rank=1,
        cve_id=f"CVE-2026-{cve_num}",
        priority=priority,
        status=status,
        risk_score=42.0,
        epss=0.12,
        cvss_base_score=7.5,
        in_kev=False,
        asset=asset,
        asset_key=asset,
        component=component,
        component_purl=purl,
        rationale=rationale,
        recommended_action=action,
        data_quality_confidence="high",
    )
    payload = MarkdownReportPayload(
        generated_at=ts,
        project_id="fuzz-proj",
        project_name="VPW Fuzz & Audit",
        run_id="fuzz-run",
        run_status="completed",
        input_type="project_state",
        filename="project-state",
        summary={"total_findings": 1},
        provider_snapshot=None,
        findings=(finding,),
    )
    doc = render_openvex_report(payload)
    assert doc["@context"] == OPENVEX_CONTEXT
    assert doc["timestamp"].endswith("Z")
    assert len(doc["statements"]) == 1
    stmt = doc["statements"][0]
    assert stmt["status"] in {"fixed", "not_affected", "under_investigation", "affected"}
    assert stmt["products"] and stmt["products"][0]["@id"]
    if stmt["status"] == "affected":
        assert isinstance(stmt.get("action_statement"), str) and stmt["action_statement"].strip()
    elif stmt["status"] == "not_affected":
        assert isinstance(stmt.get("impact_statement"), str) and stmt["impact_statement"].strip()
    elif stmt["status"] == "fixed":
        assert "Review decision:" not in str(stmt.get("status_notes", ""))

    cdx = render_cyclonedx_vex_report(payload)
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == CYCLONEDX_VEX_SPEC_VERSION
    assert len(cdx["vulnerabilities"]) == 1
    cdx_vuln = cdx["vulnerabilities"][0]
    assert cdx_vuln["analysis"]["state"] in {
        "resolved",
        "false_positive",
        "not_affected",
        "in_triage",
        "exploitable",
    }
    assert cdx_vuln["affects"] and cdx_vuln["affects"][0]["ref"]


@pytest.mark.property
@FUZZ_SETTINGS
@given(
    statuses=st.lists(_STATUS_STRATEGY, min_size=1, max_size=8),
    project_name=_SAFE_TEXT,
    rationale=_SAFE_TEXT,
)
def test_fuzz_markdown_report_never_leaks_script_tags_and_preserves_counts(
    statuses: list[str],
    project_name: str,
    rationale: str,
) -> None:
    findings = tuple(
        MarkdownReportFinding(
            operational_rank=idx + 1,
            cve_id=f"CVE-2026-{1000 + idx}",
            priority="High",
            status=st_val,
            risk_score=50.0,
            epss=0.1,
            cvss_base_score=7.5,
            in_kev=False,
            asset="api & worker",
            component="pkg@1.0",
            rationale=f"<script>alert(1)</script> {rationale}",
            recommended_action="Upgrade pkg to 1.1",
            data_quality_confidence="high",
        )
        for idx, st_val in enumerate(statuses)
    )
    payload = MarkdownReportPayload(
        generated_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=UTC),
        project_id="fuzz-proj",
        project_name=project_name or "VPW & Engine",
        run_id="fuzz-run",
        run_status="completed",
        input_type="project_state",
        filename="project-state",
        summary={"total_findings": len(findings)},
        provider_snapshot=None,
        findings=findings,
    )
    rendered = render_markdown_report(payload)
    assert "<script>" not in rendered.lower()
    assert "| Open / Actionable Findings |" in rendered
    assert "| Resolved / Fixed Findings |" in rendered


@pytest.mark.property
@FUZZ_SETTINGS
@given(
    base_action=st.sampled_from(
        [
            "Patch immediately because KEV is active.",
            "Patch quickly and verify exposure.",
            "Schedule standard remediation.",
        ]
    ),
    component=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-_.", min_size=1, max_size=24),
)
def test_fuzz_no_fix_guidance_never_instructs_immediate_patching(
    base_action: str,
    component: str,
) -> None:
    adapted = _adapt_guidance_without_fix(
        f"{base_action} Component {component} has no fixed version was captured."
    )
    assert "patch immediately" not in adapted.lower()
    assert "patch quickly" not in adapted.lower()
    assert _has_no_known_fix(adapted) is True


@pytest.mark.property
@FUZZ_SETTINGS
@given(
    input_type=st.sampled_from(_ALL_INPUT_TYPES),
    raw_bytes=st.binary(min_size=0, max_size=512),
)
def test_fuzz_all_offline_importers_handle_arbitrary_bytes_safely(
    input_type: str,
    raw_bytes: bytes,
) -> None:
    try:
        result = _REGISTRY.parse(input_type, raw_bytes, filename="fuzz.bin")
        assert isinstance(result, list)
    except (
        ImporterError,
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ET.ParseError,
    ):
        # Expected typed parse/validation failure for arbitrary malformed fuzz input.
        return


@given(
    base_items=st.lists(
        st.tuples(
            st.integers(min_value=1, max_value=30),
            st.sampled_from(["critical", "high", "medium", "low"]),
            st.sampled_from(["open", "resolved", "accepted"]),
            st.floats(min_value=0.0, max_value=100.0, allow_nan=False, allow_infinity=False),
            st.booleans(),
        ),
        max_size=25,
    ),
    target_items=st.lists(
        st.tuples(
            st.integers(min_value=1, max_value=30),
            st.sampled_from(["critical", "high", "medium", "low"]),
            st.sampled_from(["open", "resolved", "accepted"]),
            st.floats(min_value=0.0, max_value=100.0, allow_nan=False, allow_infinity=False),
            st.booleans(),
        ),
        max_size=25,
    ),
)
@settings(max_examples=80, deadline=None)
def test_fuzz_run_diff_conservation_invariants(
    base_items: list[tuple[int, str, str, float, bool]],
    target_items: list[tuple[int, str, str, float, bool]],
) -> None:
    """Run-to-run diff satisfies exact count conservation laws for any snapshot pair."""
    import uuid as _uuid

    from app.services.run_diff import RunFindingSnapshot, compute_run_diff_items

    def _to_map(
        items: list[tuple[int, str, str, float, bool]],
    ) -> dict[_uuid.UUID, RunFindingSnapshot]:
        out: dict[_uuid.UUID, RunFindingSnapshot] = {}
        for idx, prio, status, score, in_kev in items:
            fid = _uuid.uuid5(_uuid.NAMESPACE_OID, f"finding-{idx}")
            out[fid] = RunFindingSnapshot(
                finding_id=fid,
                cve_id=f"CVE-2026-{idx:04d}",
                dedup_key=f"pkg-{idx}",
                priority=prio,
                status=status,
                risk_score=score,
                in_kev=in_kev,
                recommended_action=None,
            )
        return out

    diff = compute_run_diff_items(
        base_snapshots=_to_map(base_items),
        target_snapshots=_to_map(target_items),
    )
    s = diff.summary
    assert s.base_finding_count == (
        s.resolved_count + s.escalated_count + s.downgraded_count + s.unchanged_count
    )
    assert s.target_finding_count == (
        s.added_count + s.escalated_count + s.downgraded_count + s.unchanged_count
    )
    assert s.finding_count_delta == s.target_finding_count - s.base_finding_count
    assert s.finding_count_delta == s.added_count - s.resolved_count


@pytest.mark.property
@FUZZ_SETTINGS
@given(raw_bytes=st.binary(max_size=2048))
def test_osv_json_returns_occurrences_or_a_format_specific_parse_error(raw_bytes: bytes) -> None:
    try:
        rows = _REGISTRY.parse("osv-json", raw_bytes, filename="osv.json")
    except ImporterParseError as exc:
        assert "osv-json" in str(exc)
    else:
        assert isinstance(json.loads(raw_bytes)["results"], list)
        assert isinstance(rows, list)
        assert rows
        assert all(row.source == "osv-json" for row in rows)
