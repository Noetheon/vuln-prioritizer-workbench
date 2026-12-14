"""Normalize an existing OSV-Scanner JSON report without accessing source paths."""

from __future__ import annotations

from pathlib import Path

from app.domain.engine.models import InputOccurrence, ParsedInput

from .. import _cve_support
from .common import dict_items, dict_value, load_json_object


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode().strip() or None
    return None


def _fixed_versions(advisory: dict, package: dict) -> list[str]:
    versions: dict[str, None] = {}
    for affected in dict_items(advisory.get("affected")):
        target = dict_value(affected.get("package"))
        if any(
            key in target
            and (not _text(target[key]) or _text(target[key]) != _text(package.get(key)))
            for key in ("name", "ecosystem")
        ):
            continue
        for interval in dict_items(affected.get("ranges")):
            # Git fixes are commit IDs, not package releases.
            if interval.get("type") not in (None, "SEMVER", "ECOSYSTEM"):
                continue
            for event in dict_items(interval.get("events")):
                if fixed := _text(event.get("fixed")):
                    versions[fixed] = None
    return list(versions)


def parse_osv_json(path: Path) -> ParsedInput:
    """Emit one occurrence per distinct CVE in each package advisory."""
    try:
        results = load_json_object(path, "OSV-Scanner JSON").get("results")
    except RecursionError as exc:
        raise ValueError("OSV-Scanner JSON nesting is too deep.") from exc
    if not isinstance(results, list):
        raise ValueError("Expected OSV-Scanner results array.")
    parsed = ParsedInput(input_format="osv-json")
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            raise ValueError("Expected OSV-Scanner packages array.")
        source = dict_value(result.get("source"))
        file_path = _text(source.get("path"))
        for entry in result["packages"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
                raise ValueError("Expected OSV-Scanner package object.")
            package = entry["package"]
            advisories = entry.get("vulnerabilities", [])
            if not isinstance(advisories, list):
                raise ValueError("Expected OSV-Scanner vulnerabilities array.")
            for advisory in advisories:
                parsed.total_rows += 1
                if not isinstance(advisory, dict):
                    raise ValueError("Expected OSV-Scanner vulnerability object.")
                identifier = _text(advisory.get("id"))
                aliases = advisory.get("aliases")
                ids = [_text(alias) for alias in aliases] if isinstance(aliases, list) else []
                cves = _cve_support.all_normalized_cves([identifier, *ids])
                if not cves:
                    _cve_support.normalize_cve_or_warn(
                        identifier, source_name="OSV", warnings=parsed.warnings
                    )
                    continue
                fixes = _fixed_versions(advisory, package)
                for cve in cves:
                    parsed.occurrences.append(
                        InputOccurrence(
                            cve_id=cve,
                            source_format=parsed.input_format,
                            source_id=identifier,
                            component_name=_text(package.get("name")),
                            component_version=_text(package.get("version")),
                            package_type=_text(package.get("ecosystem")),
                            purl=_text(package.get("purl")),
                            file_path=file_path,
                            target_ref=file_path,
                            target_kind=_text(source.get("type")) or "generic",
                            source_record_id=f"osv:{parsed.total_rows}:{cve}",
                            raw_severity=_text(
                                dict_value(advisory.get("database_specific")).get("severity")
                            ),
                            fix_versions=fixes,
                        )
                    )
    return parsed
