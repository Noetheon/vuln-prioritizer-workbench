#!/usr/bin/env python3
"""Atheris coverage-guided fuzz target for VPW Markdown & OpenVEX report renderers."""

from __future__ import annotations

import sys
from datetime import UTC, datetime

import atheris
from app.services.report_cyclonedx_vex import (
    CYCLONEDX_VEX_SPEC_VERSION,
    render_cyclonedx_vex_report,
)
from app.services.report_formatting import safe_inline
from app.services.report_markdown import render_markdown_report
from app.services.report_models import MarkdownReportFinding, MarkdownReportPayload
from app.services.report_openvex import OPENVEX_CONTEXT, render_openvex_report


def TestOneInput(data: bytes) -> None:
    """Fuzz report sanitization and Markdown/OpenVEX rendering invariants."""
    fdp = atheris.FuzzedDataProvider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(256)
    sanitized = safe_inline(text)
    assert "<" not in sanitized and ">" not in sanitized
    assert "\n" not in sanitized and "\r" not in sanitized

    status = fdp.PickValueInList(
        [
            "open",
            "in_review",
            "remediating",
            "accepted",
            "waived",
            "resolved",
            "fixed",
            "false_positive",
            "suppressed",
        ]
    )
    finding = MarkdownReportFinding(
        operational_rank=1,
        cve_id=f"CVE-2026-{fdp.ConsumeIntInRange(1000, 9999)}",
        priority=fdp.PickValueInList(["Critical", "High", "Medium", "Low"]),
        status=status,
        risk_score=fdp.ConsumeFloatInRange(0.0, 100.0),
        epss=fdp.ConsumeFloatInRange(0.0, 1.0),
        cvss_base_score=fdp.ConsumeFloatInRange(0.0, 10.0),
        in_kev=fdp.ConsumeBool(),
        asset=fdp.ConsumeUnicodeNoSurrogates(64) or None,
        component=fdp.ConsumeUnicodeNoSurrogates(64) or None,
        component_purl=fdp.ConsumeUnicodeNoSurrogates(96) or None,
        rationale=text or None,
        recommended_action=fdp.ConsumeUnicodeNoSurrogates(128) or None,
        data_quality_confidence="high",
    )
    payload = MarkdownReportPayload(
        generated_at=datetime(2026, 12, 10, 0, 0, 0, tzinfo=UTC),
        project_id="fuzz-project",
        project_name=fdp.ConsumeUnicodeNoSurrogates(64) or "Fuzz Project",
        run_id="fuzz-run",
        run_status="completed",
        input_type="project_state",
        filename="project-state",
        summary={"total_findings": 1},
        provider_snapshot=None,
        findings=(finding,),
    )
    md = render_markdown_report(payload)
    assert "# Technical" in md

    vex = render_openvex_report(payload)
    assert vex["@context"] == OPENVEX_CONTEXT
    assert len(vex["statements"]) == 1

    cdx = render_cyclonedx_vex_report(payload)
    assert cdx["specVersion"] == CYCLONEDX_VEX_SPEC_VERSION
    assert len(cdx["vulnerabilities"]) == 1


def main() -> None:
    """Run the Atheris fuzz target."""
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
