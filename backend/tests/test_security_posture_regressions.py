"""Permanent regression tests guarding OpenSSF Scorecard, CSP, error codes, and N+1 fixes."""

from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path

import yaml

from app.api.errors import STATUS_CODES

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"


def test_all_workflows_forbid_top_level_write_permissions() -> None:
    for workflow_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
        data = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        top_perms = data.get("permissions")
        assert isinstance(top_perms, dict), (
            f"{workflow_path.name} must declare explicit top-level permissions"
        )
        for scope, level in top_perms.items():
            assert level != "write", (
                f"{workflow_path.name} must not grant top-level write permission ({scope}: write)"
            )


def test_ci_workflows_use_hash_pinned_python_installs() -> None:
    for name in ("ci.yml", "codeql.yml", "maintenance.yml", "provider-live.yml"):
        text = (WORKFLOWS_DIR / name).read_text(encoding="utf-8")
        assert 'python -m pip install -e "backend[dev]"' not in text, (
            f"{name} must use hash-pinned backend/requirements.lock.txt"
        )
        assert "python -m pip install --require-hashes -r backend/requirements.lock.txt" in text


def test_frontend_npm_script_does_not_run_unpinned_global_npm_install() -> None:
    script = (REPO_ROOT / "scripts" / "frontend-npm.sh").read_text(encoding="utf-8")
    assert "npm install -g" not in script


def test_security_policy_includes_linked_reporting_url_and_timelines() -> None:
    policy = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    advisory_url = "https://github.com/Noetheon/vuln-prioritizer-workbench/security/advisories/new"
    assert advisory_url in policy
    assert "7 days" in policy
    assert "90 days" in policy


def test_osv_scanner_fixture_exclusions_do_not_mask_real_dependencies() -> None:
    osv_config = tomllib.loads((REPO_ROOT / "osv-scanner.toml").read_text(encoding="utf-8"))
    overrides = {
        (entry["ecosystem"], entry["name"]) for entry in osv_config.get("PackageOverrides", [])
    }
    assert overrides == {
        ("Maven", "org.apache.logging.log4j:log4j-core"),
        ("npm", "lodash"),
    }

    pkg_lock = json.loads(
        (REPO_ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8")
    )
    assert "node_modules/lodash" not in pkg_lock.get("packages", {})

    uv_lock = (REPO_ROOT / "uv.lock").read_text(encoding="utf-8")
    assert "log4j-core" not in uv_lock


def test_atheris_fuzz_harnesses_exist_and_parse_cleanly() -> None:
    fuzz_dir = REPO_ROOT / "fuzz"
    targets = sorted(fuzz_dir.glob("fuzz_*.py"))
    assert len(targets) >= 2
    for target in targets:
        source = target.read_text(encoding="utf-8")
        tree = ast.parse(source)
        assert any(
            isinstance(node, ast.Import) and any(alias.name == "atheris" for alias in node.names)
            for node in ast.walk(tree)
        ), f"{target.name} must import atheris for OpenSSF Scorecard Fuzzing detection"


def test_csp_keeps_strict_script_src_while_allowing_inline_styles() -> None:
    backend_main = (REPO_ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    nginx_conf = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    for text in (backend_main, nginx_conf):
        assert "script-src 'self';" in text
        assert "style-src 'self' 'unsafe-inline';" in text
        assert "script-src 'self' 'unsafe-inline'" not in text
        assert "unsafe-eval" not in text


def test_http_405_maps_to_method_not_allowed() -> None:
    assert STATUS_CODES[405] == "method_not_allowed"


def test_cvss_comparison_batches_decision_views_without_n_plus_one() -> None:
    source = (REPO_ROOT / "backend" / "app" / "services" / "decisions.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source)
    func = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "build_cvss_only_comparison_payload"
    )
    called_names = {
        node.func.id
        for node in ast.walk(func)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "decision_views_for_findings" in called_names
    assert "latest_finding_decision_view" not in called_names


def test_report_formatting_escapes_html_quotes_csv_formulas_and_scope_notices() -> None:
    from datetime import UTC, datetime

    from app.services.report_formatting import csv_safe_cell, report_scope, safe_html

    assert "&quot;" in safe_html('He said "alert"')
    assert csv_safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert csv_safe_cell("\tcmd") == "'\tcmd"
    assert csv_safe_cell("safe-value") == "safe-value"

    ts = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    state_msg, state_partial = report_scope(
        input_type="project_state",
        filename=None,
        run_id="12345678-aaaa",
        finding_count=2,
        generated_at=ts,
    )
    assert "2026-12-10T12:00:00Z" in state_msg
    assert state_partial is False

    state_msg_no_ts, _ = report_scope(
        input_type="project_state",
        filename=None,
        run_id="12345678-aaaa",
        finding_count=1,
        generated_at=None,
    )
    assert " as of " not in state_msg_no_ts

    reeval_msg, reeval_partial = report_scope(
        input_type="reevaluation",
        filename=None,
        run_id="12345678-aaaa",
        finding_count=3,
        generated_at=ts,
    )
    assert reeval_partial is True
    assert "12345678" in reeval_msg

    import_msg, import_partial = report_scope(
        input_type="grype-json",
        filename=None,
        run_id="12345678-aaaa",
        finding_count=4,
        generated_at=ts,
    )
    assert import_partial is False
    assert "grype-json input" in import_msg
