# Vuln Prioritizer Workbench

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Status: Beta](https://img.shields.io/badge/status-beta-orange)](#status-and-scope)
[![Local first](https://img.shields.io/badge/runtime-local--first-informational)](#quickstart)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17945/badge)](https://www.bestpractices.dev/projects/17945)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Noetheon/vuln-prioritizer-workbench/badge)](https://scorecard.dev/viewer/?uri=github.com/Noetheon/vuln-prioritizer-workbench)

Vuln Prioritizer Workbench helps teams decide which known vulnerabilities to
fix first. Import a scanner report, SBOM, or CVE list, then review the evidence
behind each priority. If a CVE affects both an internet-facing service and
an internal tool, you can compare their exposure and owners, record a
decision, and export the evidence for review.

![Vuln Prioritizer Workbench overview](docs/examples/media/workbench-dashboard.png)

## At A Glance

| Question | Answer |
| --- | --- |
| Best fit | Local security teams or maintainers who already have CVEs from scanners, SBOMs, advisories, or GitHub alerts and need a defensible triage queue. |
| Inputs | CVE lists, Trivy, Grype, OSV-Scanner, CycloneDX, SPDX, Dependency-Check, GitHub alerts, Nessus, OpenVAS, VEX, and asset context CSV. |
| Decision signals | CVSS, EPSS, CISA KEV, provider freshness, asset exposure, lifecycle state, waivers, and reviewed defensive ATT&CK/TTP context. |
| Outputs | Technical Markdown, executive HTML, JSON/gzip, CSV, SARIF, OpenVEX, CycloneDX VEX, ATT&CK Navigator, and deterministic Evidence ZIP artifacts. |
| Boundary | Local-first and single-user by default, with an optional team mode behind your own login proxy. Defensive prioritization only. No scanner, exploit runner, PoC generator, autopatcher, or AI CVE-to-ATT&CK mapper. |

## What It Does

1. **Import evidence.** The Workbench reads existing files locally. It can
   also use [Grype](docs/sbom-assessment.md) to match an SBOM against
   known CVEs on your machine.
2. **Review the queue.** Inspect the component, exposure, owner, and source
   behind a finding. Check the age of provider data before acting on a score.
3. **Record a decision.** Track remediation or document an acceptance with
   an owner, a review date, and an expiration date.
4. **Verify the record.** Generate an evidence bundle and check its manifest
   and file hashes in Evidence Center.

## Quickstart

The Workbench is one local program. It contains the API, browser application,
database migrations, demo resources, and a supervised workflow worker.

```bash
pipx install vuln-prioritizer-workbench
vpw serve
```

Or run the container image:

```bash
docker run -d --name vpw -p 127.0.0.1:8765:8765 -v vpw-data:/data \
  ghcr.io/noetheon/vuln-prioritizer-workbench:latest
```

Or install from source:

```bash
git clone https://github.com/Noetheon/vuln-prioritizer-workbench.git
cd vuln-prioritizer-workbench
pipx install ./backend
vpw serve
```

Since `v1.4.0`, every release is published to PyPI and as an amd64 and arm64
image on GHCR. Pin a version, such as `vuln-prioritizer-workbench==1.4.0` or
the `1.4.0` image tag, for repeatable installs.

Open `http://127.0.0.1:8765`. `vpw serve` creates a private platform data
directory, migrates its SQLite database, enables WAL mode, starts the worker in
the same process, and opens the browser. No Node.js or PostgreSQL installation
is needed.

Use an explicit location when the database and artifacts should stay together:

```bash
vpw serve --data-dir ./vpw-data
```

The launcher binds to loopback by default. Network binding is rejected unless
the operator deliberately supplies `--allow-network`. To share one instance
with a team, put it behind a login proxy you already run and enable team mode:
the proxy signs people in, and the Workbench records who did what. See
[Team Mode Behind A Login Proxy](docs/team-mode.md).

Docker Compose with PostgreSQL remains available for one transition release as
a **deprecated compatibility path** for existing installations:

```bash
bash scripts/launch-workbench.sh start
```

That path keeps its separate backend, frontend, worker, and PostgreSQL services;
it is not the default for new installations. Existing PostgreSQL state is not
silently copied into SQLite. Back it up and follow the explicit transition
guide before changing runtimes.

Detailed install paths for Git clones, GitHub Release ZIPs, macOS, Linux, and
Windows are in [INSTALL.md](INSTALL.md). Recovery steps for Docker, ports,
permissions, reset, update, and diagnostics are in
[TROUBLESHOOTING.md](TROUBLESHOOTING.md).

## Product Tour

Start in **Overview** to see open risk, then use **Triage** to review individual
findings. Choose **Full** for metric tiles or **Compact** for a denser summary.
Changing the layout keeps your filters and selection.

| Triage queue | Finding evidence |
| --- | --- |
| ![Prioritized triage queue](docs/examples/media/workbench-findings.png) | ![Finding detail with defensive ATT&CK/TTP context](docs/examples/media/workbench-finding-detail-ttp.png) |

| Risk acceptance | Evidence Center |
| --- | --- |
| ![Risk acceptance control center](docs/examples/media/workbench-risk-acceptance.png) | ![Generated report and evidence artifacts](docs/examples/media/workbench-reports-evidence.png) |

These screenshots show the [offline demo](docs/workbench-offline-demo.md)
at 2560×1440 with the sidebar collapsed. The demo uses a fixed provider
snapshot, so its data can appear stale. For a walkthrough of importing reports,
comparing runs, and verifying evidence, see the [user guide](docs/user_documentation.md).

## Supported Inputs

Workbench imports require an explicit `input_type`. Current public detail pages
cover every active import format:

| Format | Detail |
| --- | --- |
| CVE list | [CVE List Import](docs/cve-list-import.md) |
| Generic occurrence CSV | [Generic Occurrence CSV Import](docs/generic-occurrence-csv-import.md) |
| Trivy JSON | [Trivy JSON Import](docs/trivy-json-import.md) |
| OSV-Scanner JSON | [OSV-Scanner JSON Import](docs/osv-json-import.md) |
| Grype JSON | [Grype JSON Import](docs/grype-json-import.md) |
| CycloneDX JSON | [CycloneDX JSON Import](docs/cyclonedx-json-import.md) |
| SPDX JSON | [SPDX JSON Import](docs/spdx-json-import.md) |
| Dependency-Check JSON | [Dependency-Check JSON Import](docs/dependency-check-json-import.md) |
| GitHub alerts JSON | [GitHub Alerts JSON Import](docs/github-alerts-json-import.md) |
| Nessus XML | [Nessus XML Import](docs/nessus-xml-import.md) |
| OpenVAS XML | [OpenVAS XML Import](docs/openvas-xml-import.md) |

See the [Support Matrix](docs/support_matrix.md) for normalized provenance,
context overlays, report formats, and operational notes.

## Outputs And Evidence

Report jobs run through the durable workflow queue. With `vpw serve`, the
supervised worker consumes that queue inside the same process and writes local
artifacts for the selected analysis run:

- technical Markdown report
- executive HTML report
- stable `analysis-result.v2.json`, optionally gzip compressed for large runs
- findings CSV
- SARIF 2.1.0
- OpenVEX v0.2.0 exploitability statements (`openvex.json`)
- CycloneDX 1.6 VEX exploitability documents (`vex.cdx.json`)
- ATT&CK Navigator layer
- deterministic Evidence ZIP with manifest and verification metadata

Canonical VPW-054 demo report snapshots:

- [Technical Markdown report](docs/examples/vpw-054-workbench-technical-report.md)
- [Executive HTML report](docs/examples/vpw-054-workbench-executive-report.html)
- [Stable analysis result JSON](docs/examples/vpw-054-workbench-analysis-result.v2.json)

Start with [Reports and Evidence](docs/reports-and-evidence.md),
[Contracts](docs/contracts.md), and the
[Decision/Evidence Kernel](docs/architecture/decision-evidence-kernel.md) for
the evidence model and artifact contracts. Public examples live under
[`docs/examples/`](docs/examples/) and small contract fixtures under
[`docs/evidence/`](docs/evidence/).

## Supply-Chain Security And Self-Audit

VPW builds, scans, and audits its own releases with standard software supply-chain controls:

- **SPDX SBOMs for every release artifact:** wheel, sdist, portable ZIP bundle,
  and container images publish SPDX JSON SBOMs alongside SHA-256 checksums.
- **GitHub build provenance and SBOM attestations:** release artifacts and OCI
  images carry signed provenance and SBOM attestations via `actions/attest` and
  Docker Buildx.
- **SHA-256 pinned dependencies and workflows:** container base images, GitHub
  Actions workflows, and pre-commit hooks are pinned to immutable digests/SHAs
  and checked in CI.
- **Automated vulnerability and scorecard checks:** CI runs Syft/Grype container
  scans, `pip-audit`, `npm audit`, CodeQL, privacy checks, and weekly OpenSSF
  Scorecard analysis.
- **Dogfooding with VPW itself:** Syft SPDX SBOM and Grype CI outputs from VPW's
  own container builds are imported directly into VPW to compare CVSS-only
  baselines against context-enriched prioritization, track remediated findings
  across runs, and export OpenVEX v0.2.0 and CycloneDX 1.6 VEX statements.
- **Continuous fuzzing and mutation-tested regressions:** Atheris fuzz targets
  under `fuzz/`, Hypothesis property-based fuzzing across all offline importers
  and report renderers, and `scripts/vps-ci.sh` for repeatable local pre-push
  verification.

## Status And Scope

The current package metadata is `Development Status :: 4 - Beta`: local-first
self-hosted Workbench readiness, without public/shared deployment
certification.

VPW is defensive prioritization software with optional [local SBOM matching](docs/sbom-assessment.md).
It is not a host/network scanner, exploit framework, PoC generator, active probing tool, credential tester,
autopatcher, hosted SaaS product, ML/AI black-box scoring system, or automatic
ATT&CK inference engine. Curated ATT&CK/TTP mappings are defensive context only
and are not proof of compromise.

## Architecture

The active runtime is:

- packaged FastAPI backend and same-origin React UI under
  [`backend/app`](backend/app)
- supervised in-process worker under
  [`backend/app/workers`](backend/app/workers), backed by the durable database
  workflow queue
- SQLite in WAL mode for the standard `vpw serve` path
- React/Vite/TypeScript Workbench under [`frontend`](frontend)
- generated OpenAPI client under [`frontend/src/client`](frontend/src/client)
- domain engine under [`backend/app/domain/engine`](backend/app/domain/engine)
- MkDocs site under [`docs`](docs) and [`mkdocs.yml`](mkdocs.yml)

See [Product Architecture](docs/architecture.md),
[Current Product State](docs/current-product-state.md), and the
[Documentation Map](docs/documentation-map.md) for the fuller system map and
source-of-truth order.

## Development Checks

Use targeted checks while iterating and broader gates before handoff:

```bash
python3 -m pytest -q backend/tests/test_docs_hygiene.py --no-cov
make docs-check
make frontend-check
make check
```

For frontend screenshot evidence:

```bash
make demo-screenshot
```

## Documentation

- [Install and launch](INSTALL.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Documentation home](docs/index.md)
- [User Documentation Guide](docs/user_documentation.md)
- [Current product state](docs/current-product-state.md)
- [Documentation map](docs/documentation-map.md)
- [Documentation evidence matrix](docs/documentation-evidence-matrix.md)
- [Product Architecture](docs/architecture.md)
- [Decision Ledger architecture](docs/architecture/decision-ledger.md)
- [Single-process runtime transition](docs/single-process-runtime-transition.md)
- [Support Matrix](docs/support_matrix.md)
- [Reports and Evidence](docs/reports-and-evidence.md)
- [Demo Readiness](docs/demo-readiness.md)
- [Local/Private Workbench Deployment](docs/workbench-public-deployment.md)
- [GitHub Open Source Readiness](docs/github-open-source-readiness.md)
- [Community repository setup](docs/community_repository_setup.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Support policy](SUPPORT.md)
- [Maintainers](MAINTAINERS.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).

## GitHub Action (CI Triage & VEX Export)

Run explainable CVE prioritization directly inside GitHub Actions with step summaries, OpenVEX/CycloneDX VEX/SARIF exports, and optional priority gates:

```yaml
- name: Prioritize findings with Vuln Prioritizer Workbench
  uses: Noetheon/vuln-prioritizer-workbench@v1.6.0
  with:
    input-file: grype-results.json
    input-type: grype-json
    vex-format: both
    sarif: "true"
    fail-on-priority: critical
```

See [docs/github-action.md](docs/github-action.md) for all inputs, outputs, and local `vpw ci-triage` usage.
