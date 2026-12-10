"""Tests for `vpw ci-triage`, composite `action.yml`, and CodeQL bundle exclusion."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml
from paths import REPO_ROOT

from app.cli import main as cli_main

_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")


def test_ci_triage_generates_reports_vex_sarif_and_github_outputs(tmp_path: Path) -> None:
    """`vpw ci-triage` exports Markdown, OpenVEX, CycloneDX VEX, SARIF, and GH outputs."""
    input_file = REPO_ROOT / "data" / "input_fixtures" / "demo_workspace_occurrences.csv"
    snapshot_file = REPO_ROOT / "data" / "demo_provider_snapshot.json"
    output_dir = tmp_path / "out"
    summary_file = tmp_path / "step_summary.md"
    gh_output_file = tmp_path / "github_output.txt"

    exit_code = cli_main(
        [
            "ci-triage",
            "--input-file",
            str(input_file),
            "--input-type",
            "generic-occurrence-csv",
            "--project-name",
            "Demo CI Repo",
            "--provider-snapshot-file",
            str(snapshot_file),
            "--output-dir",
            str(output_dir),
            "--vex-format",
            "both",
            "--sarif",
            "--fail-on-priority",
            "none",
            "--step-summary-file",
            str(summary_file),
            "--github-output-file",
            str(gh_output_file),
            "--json",
        ]
    )

    assert exit_code == 0
    assert (output_dir / "technical-report.md").is_file()
    assert (output_dir / "openvex.json").is_file()
    assert (output_dir / "vex.cdx.json").is_file()
    assert (output_dir / "results.sarif").is_file()
    assert (output_dir / "ci-summary.json").is_file()

    openvex = json.loads((output_dir / "openvex.json").read_text(encoding="utf-8"))
    assert openvex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(openvex["statements"]) > 0

    cdx = json.loads((output_dir / "vex.cdx.json").read_text(encoding="utf-8"))
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.6"
    assert len(cdx["vulnerabilities"]) > 0

    sarif = json.loads((output_dir / "results.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    summary_md = summary_file.read_text(encoding="utf-8")
    assert "Demo CI Repo" in summary_md
    assert "PASS" in summary_md
    assert "Top Prioritized Findings" in summary_md

    gh_outputs = dict(
        line.split("=", 1)
        for line in gh_output_file.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )
    assert int(gh_outputs["total_findings"]) > 0
    assert gh_outputs["gate_passed"] == "true"
    assert Path(gh_outputs["openvex_path"]).name == "openvex.json"
    assert Path(gh_outputs["cyclonedx_vex_path"]).name == "vex.cdx.json"
    assert Path(gh_outputs["sarif_path"]).name == "results.sarif"


def test_ci_triage_fail_on_priority_gate_returns_exit_code_2(tmp_path: Path) -> None:
    """Policy gates fail with exit code 2 when matching open findings exist."""
    input_file = REPO_ROOT / "data" / "input_fixtures" / "demo_workspace_occurrences.csv"
    snapshot_file = REPO_ROOT / "data" / "demo_provider_snapshot.json"
    output_dir = tmp_path / "gate-out"
    gh_output_file = tmp_path / "gate_output.txt"

    exit_code = cli_main(
        [
            "ci-triage",
            "--input-file",
            str(input_file),
            "--input-type",
            "generic-occurrence-csv",
            "--provider-snapshot-file",
            str(snapshot_file),
            "--output-dir",
            str(output_dir),
            "--vex-format",
            "none",
            "--fail-on-priority",
            "kev",
            "--github-output-file",
            str(gh_output_file),
        ]
    )

    assert exit_code == 2
    assert not (output_dir / "openvex.json").exists()
    assert not (output_dir / "vex.cdx.json").exists()
    gh_outputs = dict(
        line.split("=", 1)
        for line in gh_output_file.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )
    assert gh_outputs["gate_passed"] == "false"
    assert int(gh_outputs["open_kev"]) > 0


def test_ci_triage_offline_default_needs_no_network(tmp_path: Path) -> None:
    """Default offline mode succeeds without a provider snapshot or network access."""
    cve_file = tmp_path / "cves.txt"
    cve_file.write_text("CVE-2024-3094\nCVE-2023-44487\n", encoding="utf-8")
    output_dir = tmp_path / "offline-out"

    exit_code = cli_main(
        [
            "ci-triage",
            "--input-file",
            str(cve_file),
            "--input-type",
            "cve-list",
            "--output-dir",
            str(output_dir),
            "--vex-format",
            "openvex",
        ]
    )

    assert exit_code == 0
    summary = json.loads((output_dir / "ci-summary.json").read_text(encoding="utf-8"))
    assert summary["total_findings"] == 2
    assert (output_dir / "openvex.json").is_file()
    assert not (output_dir / "vex.cdx.json").exists()


def test_root_action_yml_is_sha_pinned_and_injection_safe() -> None:
    """Composite action.yml pins remote actions by SHA and passes inputs via env."""
    action_path = REPO_ROOT / "action.yml"
    assert action_path.is_file()
    doc = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert doc["runs"]["using"] == "composite"
    steps = doc["runs"]["steps"]
    assert len(steps) >= 3

    for step in steps:
        if "uses" in step:
            assert _SHA_PIN_RE.fullmatch(step["uses"]), f"Unpinned action: {step['uses']}"
        if "run" in step:
            assert "${{ inputs." not in step["run"], "Pass inputs via env: instead of run:"


def test_codeql_excludes_minified_static_frontend_bundles() -> None:
    """CodeQL ignores generated static bundles while remaining active on source files."""
    cfg_path = REPO_ROOT / ".github" / "codeql" / "codeql-config.yml"
    assert cfg_path.is_file()
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert "backend/app/static/assets/**" in cfg["paths-ignore"]

    wf_text = (REPO_ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
    assert "config-file: ./.github/codeql/codeql-config.yml" in wf_text
