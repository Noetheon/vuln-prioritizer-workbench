"""Regression cases for OSV-Scanner reports."""

import json
from pathlib import Path

import pytest

from app.domain.engine.inputs.loader import InputLoader
from app.domain.engine.inputs.parsers.osv import parse_osv_json
from app.importers import ImporterParseError, build_importer_registry

REPORT = Path(__file__).resolve().parents[2] / "data/input_fixtures/osv_report.json"


def test_osv_auto_detection_and_source_context() -> None:
    parsed = InputLoader().load(REPORT, input_format="auto")
    assert parsed.input_format == "osv-json"
    (row,) = parsed.occurrences
    assert row.source_id == "GHSA-2345-6789-cfgh"
    assert row.target_ref == "requirements.txt"
    assert row.target_kind == "lockfile"
    assert row.fix_versions == ["1.2.0"]


def test_osv_registry_preserves_package_and_fix_context() -> None:
    (row,) = build_importer_registry().parse("osv-json", REPORT.read_bytes(), filename=REPORT.name)
    assert row.source == "osv-json"
    assert row.cve_id == "CVE-2024-12345"
    assert (row.component_name, row.component_version) == ("demo-lib", "1.0.0")
    assert row.fix_version == "1.2.0"
    assert (row.target_kind, row.target_ref) == ("lockfile", "requirements.txt")


def test_osv_aliases_and_package_specific_fixes(tmp_path: Path) -> None:
    report = json.loads(REPORT.read_text())
    package = report["results"][0]["packages"][0]
    advisory = package["vulnerabilities"][0]
    advisory["aliases"] += ["cve-2024-12345", None, {}, "CVE-2025-12345"]
    package["vulnerabilities"] += [{"id": "CVE-2025-22222"}, {"id": "NO-CVE"}]
    for name, ecosystem, kind, fix in [
        ("other", "PyPI", "ECOSYSTEM", "3"),
        ("demo-lib", "npm", "SEMVER", "4"),
        ("demo-lib", "PyPI", "GIT", "deadbeef"),
        ("demo-lib", "PyPI", "SEMVER", "1.2.0"),
        ("demo-lib", "PyPI", "SEMVER", "2.0.0"),
    ]:
        advisory["affected"].append(
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": kind, "events": [{"fixed": fix}]}],
            }
        )
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    parsed = parse_osv_json(path)
    assert parsed.total_rows == 3
    assert [r.cve_id for r in parsed.occurrences] == [
        "CVE-2024-12345",
        "CVE-2025-12345",
        "CVE-2025-22222",
    ]
    assert [r.fix_versions for r in parsed.occurrences] == [
        ["1.2.0", "2.0.0"],
        ["1.2.0", "2.0.0"],
        [],
    ]
    assert len({r.source_record_id for r in parsed.occurrences}) == 3
    assert "NO-CVE" in parsed.warnings[0]
    assert not parsed.examined_targets


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"results": [None]},
        {"results": [{"packages": [{}]}]},
        {"results": [{"packages": [{"package": {}, "vulnerabilities": {}}]}]},
        {"results": [{"packages": [{"package": {}, "vulnerabilities": [None]}]}]},
    ],
)
def test_bad_structure(data: dict) -> None:
    with pytest.raises(ImporterParseError):
        build_importer_registry().parse("osv-json", json.dumps(data).encode(), filename="bad.json")
