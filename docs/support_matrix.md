# Support Matrix

This matrix describes the active local Workbench surface. The retired Typer
analytical CLI, composite GitHub Action, runtime-config discovery, and
snapshot/rollup commands are no longer supported product paths. The new `vpw`
command is a thin Workbench runtime, Ledger, and migration launcher only.

## Python Versions

The package supports Python 3.11, 3.12, 3.13, and 3.14. CI runs the full Python
quality gate on 3.11 and backend compatibility checks on 3.12, 3.13, and 3.14.
Python 3.14 is recommended for new local installations and is used by the
Docker runtime and single-version release, audit, and maintenance jobs.
Use current security patches; package compatibility does not certify every
interpreter patch release against known vulnerabilities.

## Workbench Surfaces

| Surface | Status | Notes |
| --- | --- | --- |
| React Workbench | active | Project selection, imports, findings, finding detail, assets, waivers, providers, reports, evidence center, and settings. |
| FastAPI `/api/v1` | active | Local single-user API used by the Workbench. Routes do not require login, sessions, RBAC, API tokens, or CSRF headers. |
| `vpw serve` | active, standard | Packaged same-origin UI/API, supervised in-process workflow worker, migrations, and private SQLite WAL state on loopback. |
| Docker Compose/PostgreSQL | deprecated compatibility | Retained for one transition release, existing installations, rollback, and parity tests. Separate backend/frontend/worker services are no longer the new-install default. |
| Decision Ledger | active | Typed immutable `AnalysisEvidenceV2`/`FindingDecisionEvidenceV2` history plus materialized `finding_current_projection`, transactional dual-write, idempotent backfill, and hash/column parity verification. |
| Domain package | active | Parser, provider, scoring, enrichment, ATT&CK, SARIF, Markdown, HTML, and evidence helpers used by the Workbench services. |
| Legacy analytical CLI | removed | No Typer `analyze`/`compare`/`explain` command modules or GitHub composite Action remains active. The `vpw` launcher does not expose them. |

## Input-Format Matrix

Workbench imports require an explicit `input_type`. The UI exposes the same
concrete values accepted by `POST /api/v1/projects/{project_id}/imports`.
The domain enum still contains an internal `auto` helper for legacy parsing
boundaries, but Workbench uploads must use one of the explicit values below.

| `input_type` | Workbench import | Normalized provenance currently preserved | Notes |
| --- | --- | --- | --- |
| `cve-list` | yes | CVE ID, optional asset ref, component, version, source line/row | Plain TXT and minimal CSV CVE lists; see [CVE List Import](cve-list-import.md). |
| `generic-occurrence-csv` | yes | Component, version, PURL, package type, fix versions, target, asset context, owner, service | Additive manual-occurrence format for backlogs and spreadsheets; see [Generic Occurrence CSV Import](generic-occurrence-csv-import.md). |
| `trivy-json` | yes | Component, version, PURL, package type, path, fix versions, target image, source ID | ArtifactType determines target kind (compatibility default `image`); see [Trivy JSON Import](trivy-json-import.md). |
| `osv-json` | yes | CVE aliases, package, version, ecosystem, source path, fix versions | See [OSV-Scanner JSON Import](osv-json-import.md). |
| `grype-json` | yes | Component, version, PURL, package type, path, fix versions, target image, source ID | Keeps the first artifact location as current path evidence; see [Grype JSON Import](grype-json-import.md). |
| `cyclonedx-json` | yes | Component refs, PURLs, versions, package type, repository target, raw severity | Embedded vulnerability exports or plain inventories with optional local Grype assessment; see [CycloneDX JSON Import](cyclonedx-json-import.md). |
| `spdx-json` | yes | Package names, versions, PURLs, package purpose, file/download location, raw severity | SPDX 2.x inventories with optional local Grype, or embedded vulnerability exports; see [SPDX JSON Import](spdx-json-import.md). |
| `dependency-check-json` | yes | File name, file path, raw severity, first project reference | Current support is JSON only; see [Dependency-Check JSON Import](dependency-check-json-import.md). |
| `github-alerts-json` | yes | Advisory CVE, package name, ecosystem, manifest path, fix version, source severity | Contract assumes a pinned JSON export shape, not arbitrary API responses; see [GitHub Alerts JSON Import](github-alerts-json-import.md). |
| `nessus-xml` | yes | Host target, plugin name, service/port label, severity, source record ID | Safe local XML parsing for pinned Nessus exports; see [Nessus XML Import](nessus-xml-import.md). |
| `openvas-xml` | yes | Host target, NVT/result name, severity, source record ID | Safe local XML parsing for pinned OpenVAS-style exports; see [OpenVAS XML Import](openvas-xml-import.md). |

## Context Overlays

| Feature | Workbench status | Notes |
| --- | --- | --- |
| Provider enrichment | active | NVD CVE API 2.0, FIRST EPSS `/data/v1/epss`, and CISA KEV remain the transparent base signals. |
| Provider snapshot replay | active | Imports can use an explicit provider snapshot file with locked provider data for deterministic demos and reviews. |
| ATT&CK enrichment | active | `ctid-json` and reviewed local curated mappings are supported. LLM-generated CVE-to-ATT&CK mappings are not allowed. |
| Asset context | active | CSV asset context maps findings to owner, service, environment, exposure, and criticality. |
| VEX files | active | OpenVEX and CycloneDX VEX are accepted as local evidence overlays. |
| Waivers | active | Risk acceptance stays visible and does not delete the underlying finding evidence. |

## Report Outputs

| Output | Workbench report format | Notes |
| --- | --- | --- |
| Technical Markdown | `markdown` | Human-readable finding and decision summary. |
| Executive HTML | `html` | Static HTML report for local review. |
| Analysis JSON | `json` | Stable `analysis-result.v2.json` Workbench export. |
| Compressed JSON | `json-gzip` | Complete analysis-result.v2 JSON for large runs, gzip compressed |
| Findings CSV | `csv` | Spreadsheet-safe findings export with stable headers. |
| SARIF | `sarif` | SARIF 2.1.0 results with stable CVE-addressable rules and fingerprints. |
| Evidence ZIP | `zip` | Deterministic evidence bundle with `manifest.json`, analysis JSON, reports, provider snapshot, optional ATT&CK layer, and optional governance artifacts. |
| ATT&CK Navigator | `attack-navigator` | Navigator layer for mapped findings. |
| OpenVEX | `openvex` | OpenVEX v0.2.0 exploitability statements mapping triage status, waivers, and resolutions for downstream SBOM/VEX consumers. |
| CycloneDX VEX | `cyclonedx-vex` | CycloneDX 1.6 VEX exploitability document (`vex.cdx.json`) mapping triage status, waivers, and resolutions for SBOM/VEX toolchains. |

## Operational Notes

- Prefer the Workbench UI for local review and repeated triage.
- Start new local instances with `vpw serve`. Keep Compose only for the
  documented transition release or explicit PostgreSQL compatibility checks.
- Prefer `POST /api/v1/projects/{project_id}/imports` for automation that needs
  to feed the local Workbench directly. The response contains the queued run and
  embedded workflow; the durable queue and supervised worker perform parsing
  and persistence.
- Prefer `POST /api/v1/runs/{run_id}/report-jobs` for automation that needs
  report artifacts after a completed run. Poll or stream the returned workflow
  until it reaches a terminal state before downloading artifacts.
- Keep input files local and explicit. The Workbench prioritizes already-known
  CVEs from supplied evidence; it does not scan systems.
- This matrix was rechecked against backend/frontend format definitions and the
  Decision Ledger/read-model contract on 2026-07-10. Re-run the
  docs hygiene tests when adding or removing an import type, report format, or
  evidence field.
