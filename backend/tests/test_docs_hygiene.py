from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import yaml
from paths import REPO_ROOT

from app.importers import build_importer_registry
from app.models.reports import REPORT_FORMAT_VALUES
from app.services.workbench_capabilities import IMPORT_FORMAT_CAPABILITIES

MKDOCS_FILE = REPO_ROOT / "mkdocs.yml"
README_FILE = REPO_ROOT / "README.md"
ARCHIVE_ROOT = REPO_ROOT / "archive"
REPORTS_AND_EVIDENCE_FILE = REPO_ROOT / "docs" / "reports-and-evidence.md"
CURRENT_PRODUCT_STATE_FILE = REPO_ROOT / "docs" / "current-product-state.md"
DOCUMENTATION_MAP_FILE = REPO_ROOT / "docs" / "documentation-map.md"
DOCUMENTATION_EVIDENCE_MATRIX_FILE = REPO_ROOT / "docs" / "documentation-evidence-matrix.md"
SUPPORT_MATRIX_FILE = REPO_ROOT / "docs" / "support_matrix.md"
PYPROJECT_FILE = REPO_ROOT / "backend" / "pyproject.toml"
INPUT_OPTIONS_FILE = REPO_ROOT / "backend" / "app" / "domain" / "engine" / "options.py"
REPORT_MODELS_FILE = REPO_ROOT / "backend" / "app" / "models" / "reports.py"
FRONTEND_IMPORT_TYPES_FILE = REPO_ROOT / "frontend" / "src" / "lib" / "import-format-types.ts"
FRONTEND_CLIENT_SCHEMAS_FILE = REPO_ROOT / "frontend" / "src" / "client" / "schemas.gen.ts"
GITHUB_READINESS_FILE = REPO_ROOT / "docs" / "github-open-source-readiness.md"
RELEASE_OPERATIONS_FILE = REPO_ROOT / "docs" / "release_operations.md"
COMMUNITY_SETUP_FILE = REPO_ROOT / "docs" / "community_repository_setup.md"
REFERENCE_GAP_FILE = REPO_ROOT / "docs" / "reference_cve_prioritizer_gap_analysis.md"
WORKBENCH_OFFLINE_DEMO_FILE = REPO_ROOT / "docs" / "workbench-offline-demo.md"
FULL_STACK_TEMPLATE_MIGRATION_FILE = REPO_ROOT / "docs" / "full_stack_fastapi_template_migration.md"
VPW_TEMPLATE_SEQUENCE_FILE = REPO_ROOT / "docs" / "vpw_template_execution_sequence.md"
GITHUB_ISSUE_TEMPLATE_ROOT = REPO_ROOT / ".github" / "ISSUE_TEMPLATE"
MAINTAINERS_FILE = REPO_ROOT / "MAINTAINERS.md"
SUPPORT_FILE = REPO_ROOT / "SUPPORT.md"
USER_DOCUMENTATION_FILE = REPO_ROOT / "docs" / "user_documentation.md"
IMPORT_FORMAT_DOC_EXAMPLES = {
    "cve-list": (
        Path("docs/cve-list-import.md"),
        Path("docs/examples/cve-list.txt"),
    ),
    "generic-occurrence-csv": (
        Path("docs/generic-occurrence-csv-import.md"),
        Path("docs/examples/generic-occurrences.csv"),
    ),
    "trivy-json": (
        Path("docs/trivy-json-import.md"),
        Path("docs/examples/trivy-demo.json"),
    ),
    "osv-json": (Path("docs/osv-json-import.md"), Path("docs/examples/osv-demo.json")),
    "grype-json": (
        Path("docs/grype-json-import.md"),
        Path("docs/examples/grype-demo.json"),
    ),
    "cyclonedx-json": (
        Path("docs/cyclonedx-json-import.md"),
        Path("docs/examples/cyclonedx-demo.json"),
    ),
    "spdx-json": (
        Path("docs/spdx-json-import.md"),
        Path("docs/examples/spdx-demo.json"),
    ),
    "dependency-check-json": (
        Path("docs/dependency-check-json-import.md"),
        Path("docs/examples/dependency-check-demo.json"),
    ),
    "github-alerts-json": (
        Path("docs/github-alerts-json-import.md"),
        Path("docs/examples/github-alerts-demo.json"),
    ),
    "nessus-xml": (
        Path("docs/nessus-xml-import.md"),
        Path("docs/examples/nessus-demo.nessus"),
    ),
    "openvas-xml": (
        Path("docs/openvas-xml-import.md"),
        Path("docs/examples/openvas-demo.xml"),
    ),
}
TEXT_SUFFIXES = {
    ".css",
    ".html",
    ".js",
    ".json",
    ".md",
    ".py",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
}
MEDIA_SUFFIXES = {".gif", ".jpeg", ".jpg", ".png", ".svg", ".webp"}
CANONICAL_EVIDENCE_CONTRACT_ARTIFACTS = {
    Path("docs/evidence/vpw-050-analysis-result.v2.json"),
    Path("docs/evidence/vpw-050-findings.csv"),
    Path("docs/evidence/vpw-051-analysis.json"),
    Path("docs/evidence/vpw-051-manifest.json"),
    Path("docs/evidence/vpw-052-positive-verification.json"),
    Path("docs/evidence/vpw-052-tampered-verification.json"),
    Path("docs/evidence/vpw-054-report-snapshots.md"),
    Path("docs/evidence/vpw-060-attack-navigator-layer.json"),
}
# docs/evidence is intentionally kept only for contract artifacts validated by
# backend contract tests. Public and historical evidence belongs in
# archive/vpw-evidence so broad evidence sprawl cannot return unnoticed.
NON_PUBLIC_CONTRACT_MARKDOWN = {
    path for path in CANONICAL_EVIDENCE_CONTRACT_ARTIFACTS if path.suffix.lower() == ".md"
}
PRIVATE_DOC_ROOT_PREFIXES = ("_", ".")


def _is_non_public_docs_path(path: Path) -> bool:
    return path in NON_PUBLIC_CONTRACT_MARKDOWN


def _git_ls_files(*patterns: str) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", *patterns],
        check=True,
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        text=True,
    )
    paths = [Path(line) for line in result.stdout.splitlines() if line]
    return sorted({path for path in paths if (REPO_ROOT / path).exists()})


def _nav_markdown_pages(node: Any) -> set[Path]:
    pages: set[Path] = set()
    if isinstance(node, str):
        if node.endswith(".md"):
            pages.add(Path("docs") / node)
        return pages
    if isinstance(node, list):
        for item in node:
            pages.update(_nav_markdown_pages(item))
        return pages
    if isinstance(node, dict):
        for value in node.values():
            pages.update(_nav_markdown_pages(value))
    return pages


def _tracked_text_corpus() -> str:
    chunks: list[str] = []
    for path in _git_ls_files():
        if path.parts and path.parts[0] == "archive":
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        chunks.append((REPO_ROOT / path).read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(chunks)


def _issue_template_labels() -> set[str]:
    labels: set[str] = set()
    for path in sorted(GITHUB_ISSUE_TEMPLATE_ROOT.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        if not text.startswith("---"):
            continue
        try:
            raw_metadata = text.split("---", 2)[1]
        except IndexError:
            continue
        metadata = yaml.safe_load(raw_metadata) or {}
        raw_labels = metadata.get("labels", "")
        if isinstance(raw_labels, str):
            labels.update(label.strip() for label in raw_labels.split(",") if label.strip())
    return labels


def _backend_input_format_values() -> set[str]:
    return {capability.input_type for capability in IMPORT_FORMAT_CAPABILITIES}


def _frontend_import_format_contract_uses_capability_types() -> None:
    source = FRONTEND_IMPORT_TYPES_FILE.read_text(encoding="utf-8")
    assert 'ImportFormatCapabilityPublic["input_type"]' in source
    assert 'export type ImportInputType = "cve-list"' not in source


def _support_matrix_input_values() -> set[str]:
    support_matrix = SUPPORT_MATRIX_FILE.read_text(encoding="utf-8")
    section = support_matrix.split("## Input-Format Matrix", maxsplit=1)[1].split(
        "## Context Overlays",
        maxsplit=1,
    )[0]
    return set(re.findall(r"^\| `([^`]+)` \| yes \|", section, flags=re.MULTILINE))


def _backend_report_format_values() -> set[str]:
    return set(REPORT_FORMAT_VALUES)


def _frontend_report_format_values() -> set[str]:
    source = FRONTEND_CLIENT_SCHEMAS_FILE.read_text(encoding="utf-8")
    body = (
        source.split("export const ReportCreateSchema", maxsplit=1)[1]
        .split(
            "format: {",
            maxsplit=1,
        )[1]
        .split(
            "title: 'Format'",
            maxsplit=1,
        )[0]
    )
    return set(re.findall(r"'([^']+)'", body))


def _support_matrix_report_format_values() -> set[str]:
    support_matrix = SUPPORT_MATRIX_FILE.read_text(encoding="utf-8")
    section = support_matrix.split("## Report Outputs", maxsplit=1)[1].split(
        "## Operational Notes",
        maxsplit=1,
    )[0]
    return set(re.findall(r"^\| [^|]+ \| `([^`]+)` \|", section, flags=re.MULTILINE))


def test_mkdocs_nav_includes_all_public_markdown_pages() -> None:
    mkdocs_config = yaml.safe_load(MKDOCS_FILE.read_text(encoding="utf-8"))
    nav_pages = _nav_markdown_pages(mkdocs_config["nav"])
    docs_pages = {
        path
        for path in _git_ls_files("docs")
        if path.suffix.lower() == ".md" and not _is_non_public_docs_path(path)
    }

    assert docs_pages - nav_pages == set()


def test_docs_tree_does_not_contain_private_context_roots() -> None:
    private_roots = {
        Path("docs") / path.relative_to("docs").parts[0]
        for path in _git_ls_files("docs")
        if path.parts
        and len(path.parts) > 1
        and path.relative_to("docs").parts[0].startswith(PRIVATE_DOC_ROOT_PREFIXES)
    }

    assert private_roots == set()


def test_public_docs_media_are_referenced() -> None:
    corpus = _tracked_text_corpus()
    unreferenced: list[str] = []

    for path in _git_ls_files("docs"):
        if _is_non_public_docs_path(path):
            continue
        if path.suffix.lower() not in MEDIA_SUFFIXES:
            continue
        docs_relative = path.relative_to("docs").as_posix()
        candidates = {path.as_posix(), docs_relative, path.name}
        if not any(candidate in corpus for candidate in candidates):
            unreferenced.append(path.as_posix())

    assert unreferenced == []


def test_screenshot_tests_do_not_write_directly_to_public_docs() -> None:
    scanned_paths = [
        *sorted((REPO_ROOT / "frontend" / "tests").glob("*.ts")),
        *sorted((REPO_ROOT / "backend" / "tests").rglob("*.py")),
    ]
    scanned_paths = [path for path in scanned_paths if path.name != "test_docs_hygiene.py"]
    forbidden = ("../docs/evidence", "docs/evidence", "docs/ui-productization")
    violations = {
        str(path.relative_to(REPO_ROOT)): token
        for path in scanned_paths
        for token in forbidden
        if token in path.read_text(encoding="utf-8", errors="ignore")
    }

    assert violations == {}


def test_tracked_tree_excludes_local_artifacts() -> None:
    blocked_exact = {
        ".coverage",
        "backend-uvicorn.log",
        "frontend-vite.log",
    }
    blocked_parts = {
        ".cache",
        ".mypy_cache",
        ".playwright-cli",
        ".playwright-mcp",
        ".pytest_cache",
        ".ruff_cache",
        "__pycache__",
        "build",
        "dist",
        "htmlcov",
        "node_modules",
        "site",
        "test-results",
    }
    violations = []
    for path in _git_ls_files():
        parts = set(path.parts)
        if path.name == ".DS_Store" or path.as_posix() in blocked_exact:
            violations.append(path.as_posix())
            continue
        if parts & blocked_parts or path.suffix in {".pyc", ".pyo"}:
            violations.append(path.as_posix())

    assert violations == []


def test_docs_examples_do_not_use_template_named_artifacts() -> None:
    template_named_examples = [
        path.as_posix()
        for path in _git_ls_files("docs/examples")
        if "template" in path.name.lower()
    ]

    assert template_named_examples == []


def test_workbench_demo_docs_use_managed_snapshot_filename_in_import_field() -> None:
    active_demo_docs = {
        "README.md": README_FILE,
        "docs/index.md": REPO_ROOT / "docs" / "index.md",
        "docs/workbench-offline-demo.md": WORKBENCH_OFFLINE_DEMO_FILE,
    }
    violations = {
        name: [
            line
            for line in path.read_text(encoding="utf-8").splitlines()
            if "provider snapshot" in line.lower() and "data/demo_provider_snapshot.json" in line
        ]
        for name, path in active_demo_docs.items()
    }

    assert violations == {name: [] for name in active_demo_docs}


def test_active_quickstart_docs_use_single_process_runtime() -> None:
    active_quickstart_docs = {
        "README.md": README_FILE,
        "docs/index.md": REPO_ROOT / "docs" / "index.md",
        "docs/user_documentation.md": USER_DOCUMENTATION_FILE,
        "docs/workbench-offline-demo.md": WORKBENCH_OFFLINE_DEMO_FILE,
    }
    required = "vpw serve"
    missing = {
        name: required not in path.read_text(encoding="utf-8")
        for name, path in active_quickstart_docs.items()
    }

    assert missing == {name: False for name in active_quickstart_docs}

    combined = "\n".join(
        path.read_text(encoding="utf-8") for path in active_quickstart_docs.values()
    )
    assert "deprecated" in combined.lower()
    assert "Docker Compose" in combined


def test_gitignore_covers_workbench_runtime_artifacts() -> None:
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    required_runtime_roots = {
        "data/workbench-import-uploads/",
        "data/workbench-reports/",
        "data/workbench-provider-cache/",
        "data/provider-snapshots/",
        "diagnostics/",
    }

    assert {path for path in required_runtime_roots if path not in gitignore} == set()


def test_dependency_audit_docs_cover_frontend_build_chain_dependencies() -> None:
    active_docs = {
        "docs/dependency-and-package-policy.md": REPO_ROOT
        / "docs"
        / "dependency-and-package-policy.md",
        "docs/workbench-threat-model.md": REPO_ROOT / "docs" / "workbench-threat-model.md",
        "docs/workbench-offline-demo.md": REPO_ROOT / "docs" / "workbench-offline-demo.md",
    }
    stale_phrases = ("--omit=dev", "frontend production dependencies")
    violations = {
        name: [phrase for phrase in stale_phrases if phrase in path.read_text(encoding="utf-8")]
        for name, path in active_docs.items()
    }

    assert violations == {name: [] for name in active_docs}


def test_dependency_policy_does_not_carry_closed_dependency_prs() -> None:
    policy = (REPO_ROOT / "docs" / "dependency-and-package-policy.md").read_text(encoding="utf-8")

    assert "pull/287" not in policy
    assert "remains the linked GitHub Actions dependency-update follow-up" not in policy


def test_frontend_docs_use_current_npm_test_commands() -> None:
    active_frontend_docs = {"frontend/README.md": REPO_ROOT / "frontend" / "README.md"}
    stale_phrases = (
        "cd frontend && npm",
        "run test -- --run frontend/tests",
        "run test:ui -- --project",
    )
    violations = {
        name: [phrase for phrase in stale_phrases if phrase in path.read_text(encoding="utf-8")]
        for name, path in active_frontend_docs.items()
    }

    assert violations == {name: [] for name in active_frontend_docs}


def test_testpypi_release_docs_do_not_mix_package_indexes() -> None:
    runbook = RELEASE_OPERATIONS_FILE.read_text(encoding="utf-8")
    testpypi_section = runbook.split("## TestPyPI Validation Path", maxsplit=1)[1].split(
        "## CI Cost Policy",
        maxsplit=1,
    )[0]

    assert "--extra-index-url" not in testpypi_section
    assert "--no-deps" in testpypi_section
    assert "--only-binary=:all:" in testpypi_section


def test_issue_template_labels_are_documented() -> None:
    documented_labels = COMMUNITY_SETUP_FILE.read_text(encoding="utf-8")
    undocumented_labels = {
        label for label in _issue_template_labels() if f"`{label}`" not in documented_labels
    }

    assert undocumented_labels == set()


def test_archives_have_entrypoints_and_public_evidence_tree_is_limited() -> None:
    evidence_files = set(_git_ls_files("docs/evidence"))
    nested_evidence_files = {
        path for path in evidence_files if len(path.relative_to(Path("docs/evidence")).parts) > 1
    }
    media_artifacts = {path for path in evidence_files if path.suffix.lower() in MEDIA_SUFFIXES}

    assert evidence_files == CANONICAL_EVIDENCE_CONTRACT_ARTIFACTS
    assert nested_evidence_files == set()
    assert media_artifacts == set()

    assert (ARCHIVE_ROOT / "README.md").is_file()
    assert (ARCHIVE_ROOT / "vpw-evidence" / "README.md").is_file()
    assert (ARCHIVE_ROOT / "vpw-evidence" / "MANIFEST.md").is_file()
    assert (ARCHIVE_ROOT / "historical-planning" / "README.md").is_file()

    archive_readme = (ARCHIVE_ROOT / "README.md").read_text(encoding="utf-8")
    archive_manifest = (ARCHIVE_ROOT / "vpw-evidence" / "MANIFEST.md").read_text(encoding="utf-8")
    reports_and_evidence = REPORTS_AND_EVIDENCE_FILE.read_text(encoding="utf-8")
    assert "`build/`" in archive_readme
    assert "`docs/evidence/`" in archive_readme
    assert "`archive/vpw-evidence/`" in archive_readme
    assert "`git status --short --ignored`" in archive_readme
    assert "`make clean-local`" in archive_readme
    assert "`make clean-deps`" in archive_readme
    assert "not release evidence" in archive_readme
    assert "Do not delete user-local artifacts" in archive_readme

    assert "Evidence Ownership Matrix" in reports_and_evidence
    assert "CI artifacts" in reports_and_evidence
    assert "Historical screenshots" in reports_and_evidence
    assert "do not copy raw artifacts into `docs/evidence/`" in reports_and_evidence

    assert "Ownership Rules" in archive_manifest
    assert "Update this manifest" in archive_manifest
    assert "Do not archive secrets" in archive_manifest


def test_successful_committed_evidence_reports_point_to_existing_repo_artifacts() -> None:
    positive_report = json.loads(
        (REPO_ROOT / "docs/evidence/vpw-052-positive-verification.json").read_text(encoding="utf-8")
    )
    bundle_path = Path(positive_report["metadata"]["bundle_path"])

    assert positive_report["summary"]["ok"] is True
    assert not bundle_path.is_absolute()
    assert (REPO_ROOT / bundle_path).is_file()
    assert bundle_path.parts[:2] == ("archive", "vpw-evidence")


def test_runtime_upload_roots_are_not_tracked_as_fixtures() -> None:
    assert _git_ls_files("data/uploads") == []


def test_documentation_map_defines_current_and_historical_boundaries() -> None:
    mkdocs = yaml.safe_load(MKDOCS_FILE.read_text(encoding="utf-8"))
    nav_pages = _nav_markdown_pages(mkdocs["nav"])
    current_product_pages = _nav_markdown_pages(
        next(
            item["Current Product State"]
            for item in mkdocs["nav"]
            if "Current Product State" in item
        )
    )
    current_state = CURRENT_PRODUCT_STATE_FILE.read_text(encoding="utf-8")
    documentation_map = DOCUMENTATION_MAP_FILE.read_text(encoding="utf-8")
    pyproject = PYPROJECT_FILE.read_text(encoding="utf-8")

    assert Path("docs/current-product-state.md") in nav_pages
    assert Path("docs/documentation-map.md") in nav_pages
    assert Path("docs/architecture/decision-evidence-kernel.md") in nav_pages
    assert Path("docs/workbench-threat-model.md") in current_product_pages
    assert Path("docs/workbench-public-deployment.md") in current_product_pages
    assert "FastAPI" in current_state
    assert "`backend/app`" in current_state
    assert "React, Vite, TypeScript" in current_state
    assert "Domain core" in current_state
    assert "CLI is not the current product direction" in current_state
    assert "Historical evidence in `archive/**`" in current_state
    assert "Development Status :: 4 - Beta" in current_state
    assert "Development Status :: 4 - Beta" in pyproject
    assert "Development Status :: 5 - Production/Stable" not in pyproject
    assert "Source-Of-Truth Order" in documentation_map
    assert "Historical Reference" in documentation_map
    assert "Must not be used as current completion evidence" in documentation_map
    assert "Package maturity" in documentation_map


def test_support_matrix_tracks_active_import_and_report_formats() -> None:
    backend_inputs = _backend_input_format_values()
    documented_inputs = _support_matrix_input_values()

    _frontend_import_format_contract_uses_capability_types()
    assert documented_inputs == backend_inputs

    backend_reports = _backend_report_format_values()
    frontend_reports = _frontend_report_format_values()
    documented_reports = _support_matrix_report_format_values()

    assert backend_reports == frontend_reports
    assert documented_reports == backend_reports


def test_import_format_docs_cover_every_active_workbench_import_type() -> None:
    backend_inputs = _backend_input_format_values()
    support_matrix = SUPPORT_MATRIX_FILE.read_text(encoding="utf-8")
    mkdocs = yaml.safe_load(MKDOCS_FILE.read_text(encoding="utf-8"))
    nav_pages = _nav_markdown_pages(mkdocs["nav"])
    registry = build_importer_registry()

    assert set(IMPORT_FORMAT_DOC_EXAMPLES) == backend_inputs

    for input_type, (doc_path, example_path) in IMPORT_FORMAT_DOC_EXAMPLES.items():
        full_doc_path = REPO_ROOT / doc_path
        full_example_path = REPO_ROOT / example_path

        assert full_doc_path.is_file(), input_type
        assert full_example_path.is_file(), input_type
        assert doc_path in nav_pages, input_type
        assert f"]({doc_path.relative_to('docs').as_posix()})" in support_matrix, input_type

        doc_text = full_doc_path.read_text(encoding="utf-8")
        assert f"`{input_type}`" in doc_text
        assert example_path.relative_to("docs").as_posix() in doc_text

        occurrences = registry.parse(
            input_type,
            full_example_path.read_bytes(),
            filename=full_example_path.name,
        )
        assert occurrences, input_type


def test_documentation_evidence_matrix_records_current_architecture_baseline() -> None:
    current_state = CURRENT_PRODUCT_STATE_FILE.read_text(encoding="utf-8")
    evidence_matrix = DOCUMENTATION_EVIDENCE_MATRIX_FILE.read_text(encoding="utf-8")
    support_matrix = SUPPORT_MATRIX_FILE.read_text(encoding="utf-8")
    user_documentation = USER_DOCUMENTATION_FILE.read_text(encoding="utf-8")
    reports_and_evidence = REPORTS_AND_EVIDENCE_FILE.read_text(encoding="utf-8")
    normalized_current_state = " ".join(current_state.split())
    normalized_support_matrix = " ".join(support_matrix.split())
    normalized_user_documentation = " ".join(user_documentation.split())
    normalized_reports_and_evidence = " ".join(reports_and_evidence.split())

    for text in (current_state, evidence_matrix):
        assert "2026-07-10" in text
        assert "Decision Ledger" in text
        assert "vpw serve" in text

    assert "2026-06-13" in evidence_matrix
    assert "Public + Root" in evidence_matrix
    assert "Documentation Audit Findings" in evidence_matrix

    assert "Workflow v2 documentation was checked" in evidence_matrix
    assert "evidence-first read-model consolidation" in evidence_matrix
    assert "backend/app/decision_core/readmodels.py" in evidence_matrix
    assert "current state lives in `finding_current_projection`" in evidence_matrix
    assert "per-table row/content digests" in evidence_matrix
    assert "provider/version wording baseline was refreshed" in current_state
    assert "MkDocs navigation covers 89 public pages" in evidence_matrix
    assert "Every active Workbench import type now has a dedicated public import page" in (
        evidence_matrix
    )
    assert "Supported Workbench import types" in evidence_matrix
    assert "Supported Workbench report formats" in evidence_matrix
    assert "backend/app/decision_core/producer.py" in evidence_matrix
    assert "workflow-result-ref.v2" in evidence_matrix
    assert "NVD CVE API 2.0 uses `cveIds`" in evidence_matrix
    assert "FIRST EPSS exposes `/data/v1/epss`" in evidence_matrix
    assert "official `cisagov/kev-data` mirror" in evidence_matrix
    assert "MITRE lists ATT&CK v19.1 as current" in evidence_matrix
    assert "not as live-provider uptime proof" in normalized_current_state

    for source_claim in (
        "NVD CVE API 2.0",
        "FIRST EPSS `/data/v1/epss`",
        "CISA KEV",
    ):
        assert source_claim in normalized_support_matrix
        assert source_claim in normalized_user_documentation

    assert "cryptographic signature" in normalized_reports_and_evidence
    assert "proof that provider data was fresh" in normalized_reports_and_evidence


def test_current_docs_do_not_reframe_workbench_as_cli_or_release_gate() -> None:
    reference_gap = REFERENCE_GAP_FILE.read_text(encoding="utf-8")
    offline_demo = WORKBENCH_OFFLINE_DEMO_FILE.read_text(encoding="utf-8")
    docs_index = (REPO_ROOT / "docs" / "index.md").read_text(encoding="utf-8")
    release_notes = (REPO_ROOT / "docs" / "releases" / "v1.1.0.md").read_text(encoding="utf-8")
    workbench_release_notes = (REPO_ROOT / "docs" / "releases" / "workbench-v1.0.0.md").read_text(
        encoding="utf-8"
    )
    normalized_reference_gap = " ".join(reference_gap.split())
    normalized_release_notes = " ".join(release_notes.split())
    normalized_workbench_release_notes = " ".join(workbench_release_notes.split())

    assert "broader CLI/CI workflow tool" not in normalized_reference_gap
    assert "old CLI/CI-oriented surfaces are historical" in normalized_reference_gap
    assert "release-readiness path" not in offline_demo
    assert "reproducible local demo path" in offline_demo
    assert "not part of the normal local Workbench development path" in docs_index
    assert "current Workbench-ready tree" not in normalized_release_notes
    assert "historical public package release" in normalized_release_notes
    assert "not current product surfaces" in normalized_release_notes
    assert "does not expose API-token gating" in normalized_release_notes
    assert "post-v1.0 package-line work" in normalized_workbench_release_notes
    assert "does not expose API-token gating" in normalized_workbench_release_notes


def test_active_docs_do_not_publish_removed_cli_report_examples() -> None:
    mkdocs = yaml.safe_load(MKDOCS_FILE.read_text(encoding="utf-8"))
    nav_pages = _nav_markdown_pages(mkdocs["nav"])
    offline_demo = WORKBENCH_OFFLINE_DEMO_FILE.read_text(encoding="utf-8")
    removed_examples = {
        Path("docs/example_compare.md"),
        Path("docs/example_explain.json"),
        Path("docs/example_attack_compare.md"),
        Path("docs/example_attack_explain.json"),
    }

    assert nav_pages.isdisjoint(removed_examples)
    assert all(not (REPO_ROOT / path).exists() for path in removed_examples)
    assert "docs/example_compare.md" not in offline_demo
    assert "docs/example_explain.json" not in offline_demo
    assert "docs/example_attack_compare.md" not in offline_demo
    assert "docs/example_attack_explain.json" not in offline_demo


def test_template_history_docs_do_not_restore_auth_or_cli_guardrails() -> None:
    migration = FULL_STACK_TEMPLATE_MIGRATION_FILE.read_text(encoding="utf-8")
    sequence = VPW_TEMPLATE_SEQUENCE_FILE.read_text(encoding="utf-8")
    normalized_migration = " ".join(migration.split())
    normalized_sequence = " ".join(sequence.split())

    assert "Migration Rules Preserved As Current Guardrails" not in migration
    assert "Use the official template auth" not in migration
    assert "not current product guardrails" in normalized_migration
    assert "CLI was removed from the active product" in normalized_migration
    assert "template auth/login tests are green" not in sequence
    assert "preserving template user/auth behavior" not in sequence
    assert "does not need to preserve the removed CLI surface" in normalized_sequence


def test_root_roadmap_keeps_local_workbench_work_lightweight() -> None:
    roadmap = (REPO_ROOT / "ROADMAP.md").read_text(encoding="utf-8")

    assert "ordinary local Workbench changes small" in roadmap
    assert "Formal roadmap issue grouping is only needed" in roadmap
    assert (
        "Template Replacement Strategy](docs/architecture/template-replacement.md) (historical)"
        in (roadmap)
    )


def test_user_documentation_keeps_demo_path_separate_from_release_evidence() -> None:
    user_documentation = USER_DOCUMENTATION_FILE.read_text(encoding="utf-8")

    assert "vpw serve" in user_documentation
    assert "supervised worker" in user_documentation
    assert "reproducible local demos" in user_documentation
    assert "release evidence" not in user_documentation


def test_github_open_source_entrypoints_are_linked_and_versioned() -> None:
    mkdocs = yaml.safe_load(MKDOCS_FILE.read_text(encoding="utf-8"))
    nav_pages = _nav_markdown_pages(mkdocs["nav"])
    readme = README_FILE.read_text(encoding="utf-8")
    documentation_map = DOCUMENTATION_MAP_FILE.read_text(encoding="utf-8")
    github_readiness = GITHUB_READINESS_FILE.read_text(encoding="utf-8")
    community_setup = COMMUNITY_SETUP_FILE.read_text(encoding="utf-8")
    maintainers = MAINTAINERS_FILE.read_text(encoding="utf-8")
    support = SUPPORT_FILE.read_text(encoding="utf-8")

    assert Path("docs/github-open-source-readiness.md") in nav_pages
    for path in (
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "SUPPORT.md",
        "MAINTAINERS.md",
        "CHANGELOG.md",
        "docs/github-open-source-readiness.md",
    ):
        assert path in readme

    assert "Open-source repository health" in documentation_map
    assert "GitHub-Side Settings Checklist" in github_readiness
    assert "lighter default checklist" in github_readiness
    assert "only required when the linked issue or PR explicitly scopes that work" in (
        github_readiness
    )
    assert "`MAINTAINERS.md`" in github_readiness
    assert "`SECURITY.md`" in github_readiness
    assert "`CONTRIBUTING.md`" in github_readiness
    assert "`SUPPORT.md`" in github_readiness
    assert "`CODE_OF_CONDUCT.md`" in github_readiness
    assert "Release Ownership" in maintainers
    assert "Security issues follow `SECURITY.md`" in maintainers
    assert "github-open-source-readiness.md" in support
    assert "GitHub Open Source Readiness" in community_setup
