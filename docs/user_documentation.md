# User Documentation Guide

This guide is the external-user entry point for Vuln Prioritizer Workbench. It
links the shortest practical path for a first run, the local Workbench demo, and
the reference pages that explain architecture, data, scoring, providers,
reports, ATT&CK, and security boundaries.

`vuln-prioritizer-workbench` prioritizes known CVEs from existing inputs. It does not
scan systems, exploit vulnerabilities, patch software, or infer ATT&CK mappings
from descriptions, keywords, or AI output.

## First Run

Use this path when you already have CVE evidence or scanner exports.

```bash
pipx install vuln-prioritizer-workbench
vpw serve
```

Since `v1.4.0`, every release is published to PyPI and as a container image
(`ghcr.io/noetheon/vuln-prioritizer-workbench`). To run unreleased changes,
install from a checkout:

```bash
git clone https://github.com/Noetheon/vuln-prioritizer-workbench.git
cd vuln-prioritizer-workbench
pipx install ./backend
vpw serve
```

[INSTALL.md](https://github.com/Noetheon/vuln-prioritizer-workbench/blob/main/INSTALL.md)
covers Docker and sharing one instance with a team.
Open `http://127.0.0.1:8765`. The Overview opens with a setup checklist:
create a project, import scanner findings, add asset context (exposure,
criticality, owners), and generate the first report. Each step links to the
page that does it, and the checklist stays until the project has its first
report. `GET /api/v1/projects/{project_id}/onboarding` returns the same
progress. Choose the input type explicitly when you import, so parsing does
not depend on filename detection.

Until the first import, Data Sources shows NVD, EPSS, and KEV as "Not fetched
yet" with no warnings: nothing is wrong, the first import fetches them.
The supervised worker starts with the browser runtime. Imports, provider
refreshes, reports, and native re-evaluations enqueue durable Workflow v2 jobs
and do not complete inside the initial HTTP request.

Use the [support matrix](support_matrix.md) before wiring imports or reports
into local automation. It lists supported input formats, output contracts, and
Workbench coverage.

## Workbench Pages

The sidebar groups project work, governance, and system settings.

| Menu | Address | What it is for |
| --- | --- | --- |
| Overview | `/` | Review open risk and plan remediation. |
| Triage | `/triage` | Prioritize findings and open details at `/findings/<id>`. |
| Assets | `/assets` | Maintain owners, services, exposure, and criticality. |
| Imports | `/imports` | Import scanner reports, SBOMs, or CVE lists and compare runs. |
| Projects | `/projects` | Create, rename, or delete projects. |
| Risk Acceptance | `/risk-acceptance` | Time-bound risk acceptances (waivers) and their reviews. |
| Priority Policy | `/policy` | The project's priority thresholds and SLA targets. |
| Evidence Center | `/evidence` | Reports and verifiable evidence bundles. |
| Data Sources | `/data-sources` | Freshness of NVD, EPSS, and KEV data. |
| Workspace Settings | `/settings` | Runtime, diagnostics, and configuration. |

Choose the active project in the page header.
Switching keeps your Triage filters but starts the list at its first page,
and from a finding or an import run it returns to Triage or Imports.

On pages with a summary, choose **Full** for metric tiles or **Compact**
for a shorter row of the same metrics. The choice applies across projects in
this browser. It leaves filters, selection, and project data unchanged.
Dates in the Workbench use English month names. Times follow the browser's
time zone.

Bookmarks from earlier versions keep working: `/findings`, `/reports`,
`/waivers`, and `/providers` redirect to the pages above. The API keeps its
own resource names (`/api/v1/.../findings`, `/reports`, `/waivers`,
`/providers`).

## Import and compare reports

1. Open **Imports** and choose **New import**. Select the format that matches
   your file. For example, an existing [OSV-Scanner JSON report](osv-json-import.md)
   uses `osv-json`.
2. Open a completed run and select **Review findings**. If the project has
   another comparable run, select it under **Baseline run**.
3. In **Run comparison**, select **All changes** or a category such as
   **Escalated**. When changes match, choose **CSV** or **JSON** to download
   every matching row, including those outside the preview.

## Local Workbench Demo

Use this path when you want a reproducible browser demo without customer data
or live-provider-only behavior.

```bash
vpw serve
```

Use **Load demo workspace** on the dashboard. Packaged provider and ATT&CK
resources seed or repair the deterministic Online Shop Demo Workspace.

Maintainers can run the underlying fixture checks:

```bash
make install
make provider-snapshot-validate
```

Then follow the
step-by-step [Workbench offline demo runbook](workbench-offline-demo.md). That
runbook covers import, locked provider replay, findings review, provider
freshness, reports, evidence bundles, screenshot capture, fallback artifacts,
and no-secret rules.

The active browser Workbench uses the backend runtime under `backend/app` and
the generated `/api/v1` browser client:

`GET http://127.0.0.1:8765/api/v1/workbench/health` exposes the same active
runtime health contract.

Compose/PostgreSQL remains a deprecated compatibility smoke path with isolated
backend `18080` and frontend `15174` ports by default:

```bash
make docker-demo-smoke
```

Override the host bindings when those smoke ports are unavailable while
preserving the same Compose services:

```bash
DOCKER_DEMO_BACKEND_PORT=18081 DOCKER_DEMO_FRONTEND_PORT=15175 make docker-demo-smoke
```

## Documentation Map

| Need | Start here | What it covers |
| --- | --- | --- |
| Product scope and non-goals | [concept.md](concept.md), [README](https://github.com/Noetheon/vuln-prioritizer-workbench/blob/main/README.md) | Known-CVE prioritization, local-first Workbench scope, and explicit non-scanner boundaries. |
| Quickstart and transition | [README](https://github.com/Noetheon/vuln-prioritizer-workbench/blob/main/README.md), [Workbench offline demo](workbench-offline-demo.md), [runtime transition](single-process-runtime-transition.md) | `vpw serve`, demo fixtures, and the deprecated Compose migration/rollback path. |
| Architecture | [Architecture overview](architecture/index.md), [Decision Ledger](architecture/decision-ledger.md) | Workbench surface, immutable/current decision data, input normalization, provider enrichment, prioritization, reporting, cache, and contract boundaries. |
| Data model and contracts | [Contracts](contracts.md), [Decision/Evidence Kernel](architecture/decision-evidence-kernel.md), [Decision Ledger](architecture/decision-ledger.md), [Core Workbench schema](architecture/core-workbench-schema.md), [Analysis run provider schema](architecture/analysis-run-provider-schema.md) | JSON envelopes, immutable history, current projection, schema versions, active Workbench models, analysis runs, provider evidence, kernel-first evidence production, and API rules. |
| Import formats | [Support matrix](support_matrix.md), [CVE list](cve-list-import.md), [Generic occurrence CSV](generic-occurrence-csv-import.md), [Trivy JSON](trivy-json-import.md), [Grype JSON](grype-json-import.md), [OSV-Scanner JSON](osv-json-import.md), [CycloneDX JSON](cyclonedx-json-import.md), [SPDX JSON](spdx-json-import.md), [Dependency-Check JSON](dependency-check-json-import.md), [GitHub alerts JSON](github-alerts-json-import.md), [Nessus XML](nessus-xml-import.md), [OpenVAS XML](openvas-xml-import.md) | Supported file formats, preserved provenance, parser safety boundaries, and CI guidance. |
| Providers and replay | [Provider cache and snapshots](architecture/vpw-022-provider-cache-status-snapshots.md), [Provider snapshot replay](architecture/vpw-026-provider-snapshot-replay.md), [Provider data quality flags](architecture/vpw-027-provider-data-quality-flags.md) | NVD, EPSS, KEV, cache state, locked snapshots, confidence/freshness flags, and replay behavior. |
| Scoring and explanation | [Methodology](methodology.md), [Contracts](contracts.md) | Base priority from CVSS, EPSS, and KEV; operational score; decision guidance; comparison and explain semantics. |
| Re-evaluation and decision history | [Evaluation revisions](architecture/evaluation-revisions.md) | Re-evaluate stored observations, explicitly adopt a provider snapshot, and compare immutable decisions without changing the original observation time. |
| Dashboard risk simulation | [Risk reduction opportunities](risk-reduction-opportunities.md) | Mean actionable score, exact opportunity scope, remaining finding count, and the distinction between simulation and verified remediation. |
| Reports and evidence | [Support matrix](support_matrix.md), [Contracts](contracts.md), [Evidence archive](evidence.md) | Markdown, JSON, SARIF, HTML, CSV, evidence ZIP manifests, verification, and governance artifacts. |
| ATT&CK boundaries | [ATT&CK/TTP methodology](attack-ttp-methodology.md), [Workbench ATT&CK methodology](workbench-attack-methodology.md), [Methodology](methodology.md) | CTID/local mapping sources, confidence, no heuristic mappings, tactic/technique/procedure boundary, and report wording rules. |
| Security and deployment limits | [Workbench threat model](workbench-threat-model.md), [Local/private deployment runbook](workbench-public-deployment.md) | Local-first assumptions, upload/download controls, secret redaction, public-exposure blockers, Docker and dependency evidence. |
| Reports and integrations | [Reporting and CI integrations](integrations/reporting_and_ci.md) | SARIF validation, summaries, evidence bundles, fail gates, and report artifacts. |
| Current release status | [v1.6.0 release notes](releases/v1.6.0.md), [Roadmap](roadmap.md) | Current package line, Workbench milestone evidence, shipped surfaces, and deliberate future scope. |

## Data And Provider Boundaries

The Workbench normalizes existing vulnerability evidence into occurrence
records, deduplicates CVEs for enrichment, and preserves provenance for review.
Provider enrichment uses NVD, FIRST EPSS, and CISA KEV with local cache and
locked snapshot support. ATT&CK context is optional and file-based.
Provider identities are intentionally explicit: NVD data comes from NVD CVE API
2.0, EPSS data comes from FIRST EPSS `/data/v1/epss`, and KEV data comes from
CISA KEV or its official `cisagov/kev-data` mirror. Live-provider availability
can vary, so locked snapshots are the reproducible path for demos and reviewer
handoff.

The base priority remains transparent:

- `Critical`: KEV, or high EPSS plus high CVSS.
- `High`: high EPSS or high CVSS.
- `Medium`: medium CVSS or medium EPSS.
- `Low`: everything else.

Asset context, defensive context, ATT&CK, VEX, waivers, and governance state add
explanation, routing, visibility, or applicability context. They do not become a
hidden replacement for the base CVSS, EPSS, and KEV decision rule.

### Project priority policy

Each project can change the thresholds of that rule and the SLA each priority
gets on the **Priority Policy** page (`/policy`). The SLA figures on a
finding and in the Triage quick view, and "Why this priority?", link to it.
The same form is under **Projects > Settings > Configuration**, and the API is
`GET`/`PUT /api/v1/projects/{project_id}/policy`. Saving records a new policy version and,
by default, re-evaluates the project's findings. New imports use the current
policy. Every decision records the policy it was evaluated with, so replays and
reports stay reproducible; findings keep their old policy until they are
re-evaluated. **Use defaults** restores the default thresholds and SLA targets
(24 hours, 7 days, 30 days, and 90 days from Critical to Low).

## Re-evaluation And Recorded Decisions

Use **Re-evaluate** on the project dashboard to evaluate the project's findings,
or on a finding to evaluate that finding. It uses stored observations with the
current asset and governance context. Keep the recorded provider evidence
or explicitly choose the latest available provider snapshot, add an optional
reason, and select **Start re-evaluation**. The status beside the control tracks
the background evaluation and shows failures. Refreshing provider data alone
does not adopt it into existing decisions; re-evaluation uses the chosen stored
snapshot and does not fetch live providers.

Open **History** in Finding Detail to review decision revisions. Each revision
distinguishes when the decision was evaluated from when its scanner evidence
was last observed, identifies the current decision and its provenance, and
shows changes from the preceding revision. Re-evaluation does not perform a
new scan, advance the observation time, or prove that a finding was fixed.
Legacy revisions without complete replay inputs remain readable; a new import
is required before those findings can be re-evaluated.

## Closing Findings And Rescans

Findings close in two ways, and both are recorded in the finding's **History**
tab under **Status changes** with who or what changed the status and why.

- **Rescans.** When a new import examines a target with the same source format
  (for example, a Trivy report for the same image), open findings that format
  previously reported for that target and that the new file no longer lists
  become `resolved`. A later import that reports a resolved finding again
  reopens it. Findings on targets the new file did not examine, findings from
  other formats, and CVE-only lists are left untouched. A Trivy or Grype report
  that lists no vulnerabilities is accepted when it names the targets it
  examined, so a clean rescan closes the remaining findings. Clear **Resolve
  findings this import no longer reports** in the import review step, or send
  `resolve_missing=false`, for partial exports.
- **Analysts.** Set **Resolved** or **False positive** on Finding Detail, or
  select rows in the Triage queue and choose **Set status…** to change up to
  500 findings at once. Both closing statuses require a reason. False
  positives stay closed when a later scan reports them again. Accepted,
  suppressed, and fixed remain owned by waivers and VEX; bulk changes skip
  those findings and say why.
- **Accepting risk.** Choose **Accept risk…** on a finding, or select rows in
  the Triage queue and choose **Accept risk…**, to record a time-bound
  acceptance for exactly those findings: owner, reason, review and expiry
  dates, and approval evidence, one acceptance per finding
  (`POST /api/v1/projects/{project_id}/waivers/bulk` takes up to 100
  findings at once). Only open work can be accepted this way. For a broader
  scope (a CVE across assets, an asset, or a service), use **Record accepted
  risk** on the Risk Acceptance page; its finding and asset fields list the
  project's findings and assets, and the CVE, asset key, and service fields
  suggest the values the project already has.

**Triage** opens with **Open work**, which includes open findings and those
in review or remediation. The API uses `open_work=true` for the same scope.
Choose **All statuses** to include closed, accepted, and suppressed findings.
The summary counts matching findings across all pages. Select a nonzero
**Critical**, **High**, **KEV**, or **Overdue** count to narrow the queue.
Select the same shortcut again to remove it.

On wide screens, **Priority**, **Score**, **Finding**, and **Component** have
separate sortable columns. Narrow layouts use cards with the same selection
and sorting controls. Switching layouts preserves the selected rows and sort
order. Closed findings retain their recorded decisions and appear with a muted
priority, without an active score or SLA.

A quick view such as **Overdue** adds its condition to your existing filters.
Changing the quick view replaces that condition. **Reset** clears all filters.
While rows are selected, the bulk action bar stays in view.

SLA labels in the finding views come from recorded decision guidance, with the
target in days ("Emergency · 1 day"; a target that is not whole days stays in
hours). Missing guidance is shown explicitly.
Open work (open, in review, remediating) also gets an SLA due date: the time
the Workbench first saw the finding plus the SLA target recorded with its
current decision (by default 24 hours for Critical, 7 days for High, 30 days
for Medium, and 90 days for Low). Triage and Finding Detail mark findings as
**Overdue**, **Due soon** (the last quarter of the window), or on track, and
the **SLA** filter (`sla=overdue|due_soon|on_track` in the findings API) and
the **Overdue** view list them. An escalation keeps the original start, so a
finding that becomes Critical long after it was first seen is overdue at
once. Closed and governed findings have no due date. Reports keep their
recorded SLA labels only, so a report does not change with the time it is
opened.
The Evidence Center's Decision Summary likewise uses the selected run's stored
recommendations and SLA guidance. A critical finding count or KEV membership
alone does not establish production exposure or an incident in the project.

The Overview leads with open risk, the sum of the scores of open work. It
rises when an import adds findings and falls when findings close, so a larger
backlog never reads as progress. Next to it are open critical, open KEV,
overdue, and, over the last 90 days, SLA compliance and mean time to remediate.
The remediation simulation removes the selected findings' scores from open
risk; selecting simulated actions does not mark findings fixed. See [Risk reduction opportunities](risk-reduction-opportunities.md)
for the calculation and [Evaluation revisions](architecture/evaluation-revisions.md)
for replay, provenance, and compatibility details.

## Reports And Evidence Path

Import existing CVE evidence, review individual findings in **Triage**, then
generate reports in **Evidence Center**. The Reports API supports Markdown, HTML, JSON, CSV, SARIF,
ATT&CK Navigator, and Evidence ZIP artifacts, and the Evidence ZIP can be
verified from the same Workbench screen.

Archive only repository-relative evidence paths, generated hashes, command
output, and the verification JSON. Do not archive `.env` files, API keys,
tokens, cookies, browser profiles, shell history, private home-directory paths,
or customer scanner exports in public docs.

## Known Limitations

- The Workbench is local-first and single-node by default.
- The standard runtime uses SQLite WAL plus one supervised workflow worker.
  Deprecated Compose uses private single-node PostgreSQL plus a separate worker
  during the transition release.
- Public internet exposure, SSO, multi-tenancy, managed backups, retention
  policy, multi-node worker fleets, and organization-wide ticket-sync
  governance are outside the current local-first threat model.
- Evidence bundles provide integrity metadata, not encryption.
- Live provider availability can vary; use locked provider snapshots for
  reproducible local demos.
- ATT&CK coverage depends on CTID or reviewed local mapping data. Unmapped CVEs
  stay unmapped.
- The tool does not scan systems, prove exploitation, generate payloads, create
  exploit steps, or autopatch.

## Screenshot Inventory

The README and docs use checked-in screenshots from the locked offline demo
path. They are safe public demo assets and should be refreshed only as part of a
documented docs refresh change.

- `docs/examples/media/html-report-preview.png`
- `docs/examples/media/workbench-dashboard.png`
- `docs/examples/media/workbench-findings.png`
- `docs/examples/media/workbench-finding-detail-ttp.png`
- `docs/examples/media/workbench-risk-acceptance.png`
- `docs/examples/media/workbench-reports-evidence.png`
- `docs/media/grid.png`
