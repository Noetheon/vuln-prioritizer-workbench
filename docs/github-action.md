# GitHub Action & CI Triage (`vpw ci-triage`)

Vuln Prioritizer Workbench ships a reusable composite GitHub Action (`action.yml`) backed by the `vpw ci-triage` CLI subcommand. It runs against an ephemeral SQLite database inside the runner, prioritizes scanner or SBOM findings, writes a Markdown triage summary directly to `$GITHUB_STEP_SUMMARY`, exports VEX (`openvex.json`, `vex.cdx.json`) and optional SARIF 2.1.0 artifacts, and can optionally fail the workflow when policy thresholds are breached.

## Quick Start

```yaml
- name: Prioritize findings with Vuln Prioritizer Workbench
  id: vpw
  uses: Noetheon/vuln-prioritizer-workbench@v1.6.0
  with:
    input-file: grype-results.json
    input-type: grype-json
    vex-format: both
    sarif: "true"
    fail-on-priority: critical
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `input-file` | *(required)* | Scanner report, SBOM, or CVE list file to analyze. |
| `input-type` | `grype-json` | Input format (`grype-json`, `trivy-json`, `cyclonedx-json`, `spdx-json`, `generic-occurrence-csv`, `cve-list`, etc.). |
| `project-name` | `${{ github.repository }}` | Label displayed in the step summary and generated reports. |
| `asset-context-file` | `""` | Optional asset-context CSV/JSON overlay file. |
| `vex-file` | `""` | Optional input OpenVEX or CycloneDX VEX document. |
| `provider-snapshot-file` | `""` | Optional locked provider snapshot JSON for deterministic offline runs. |
| `output-dir` | `vpw-ci-output` | Directory where exported Markdown, VEX, SARIF, and JSON summary files are written. |
| `vex-format` | `both` | VEX outputs to emit: `none`, `openvex`, `cyclonedx-vex`, or `both`. |
| `sarif` | `false` | Emit `results.sarif` (SARIF 2.1.0) for GitHub Code Scanning uploads. |
| `enrich-network` | `false` | Fetch live NVD/EPSS/KEV enrichment when no provider snapshot is given. |
| `fail-on-priority` | `none` | Policy gate: `none`, `critical`, `high`, or `kev` (exits with code `2` on breach). |
| `python-version` | `3.14` | Python runtime version used inside the isolated action virtualenv. |

## Outputs

- `total-findings`, `open-findings`, `open-critical`, `open-high`, `open-kev`, `risk-index`
- `markdown-path`, `openvex-path`, `cyclonedx-vex-path`, `sarif-path`, `summary-json-path`
- `gate-passed` (`"true"` or `"false"`)

## Local CLI Usage

The same workflow runs locally or in any CI system (GitLab CI, Jenkins, Forgejo) without starting the web server:

```bash
vpw ci-triage \
  --input-file grype-results.json \
  --input-type grype-json \
  --output-dir vpw-ci-output \
  --vex-format both \
  --sarif \
  --fail-on-priority critical \
  --json
```
