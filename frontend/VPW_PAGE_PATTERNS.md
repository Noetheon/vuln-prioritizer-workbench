# Workbench page patterns

Use the task to choose a page structure. Follow the shared shell, command
panel and table patterns in `frontend/DESIGN.md`. Review a new summary
alongside Evidence Center, Triage and Assets at the same width.

## Global Structure

Keep the same reading and keyboard order throughout the workbench.

1. AppShell shows one route title, the layout switch on summary pages, the
   project selector and workspace health. Omit a sentence defining the route.
2. The command panel identifies scope and the available actions. Place relevant
   facts in the same panel, below a divider.
3. Put filters above the data they control.
4. Give the primary table, register, manifest or editor an accessible name.
   Do not restate the scope, project or unfiltered total in a table subtitle.
5. Follow the main task with secondary analysis, provenance or history.

A count that changes with filters, an actual warning, the effect of saving or a
next step in an empty state is useful. Keep that information near its control.
Omit captions that paraphrase a label. Reserve a second line for new information.

If the facts above a notice already identify the subject, use
`<VpwStatusBanner inline title={subject}>`. The subject names the status for
assistive technology. The visible message gives the source, consequence or
next step once. Keep distinct headings on failed operations, mismatched
scopes and recorded project states that users could mistake for live data.

## Allowed Page Types

### List And Register Routes

Examples: Triage, Assets, Risk Acceptance, Projects directory.

- Start with the shell title. An inventory may go directly to its toolbar and table.
  Add a heading only for a distinct object, task or region. Omit filler descriptions.
- Prefer an inline result count for a single list. Display a concise scope such as
  “2 of 5 assets” and keep its summary and service grouping on the same records.
  Labels such as “Project totals” identify a deliberately wider scope.
- For a dense queue, show scoped filter buttons when counts lead to the matching
  records. Keep active filters and reset reachable. Preserve native keyboard behavior.
- For multiple independent measurements with useful explanations, use the
  shared `MetricStrip` adapter. Omit a metric if its only purpose is symmetry.
- Controls: one `VpwFilterBar` or equivalent local filter row.
- Data: `VpwTableCard` with the table/register as the main object.
  Use `mobileCards="paired"` on `VpwDataTable` for short register facts. Keep
  long fields such as decision text on a separate row with `mobileFullWidth`.
  Actions span both columns. The stacked layout remains available for prose.
  Use `vpw-table-card--inline-actions` for one short action such as Refresh.
- Secondary content: unframed sections or panels, not another decorative card
  wall.

### Summary and workflow

Use `VpwCommandPanel variant="summary"` with `MetricStrip` children. Put
commands in `actions`. Full is the default. It separates the heading and actions
from aligned value tiles with a horizontal rule, following Report scope in
Evidence Center. Compact uses the same order and the same controls with smaller
insets, inline counts and thin vertical separators. Text and source identifiers
may still wrap. Both layouts must keep selection, status, scope and units.

The shell stores `vpw-summary-density` in the browser. The preference is shared
across projects and tabs and persists after reload where storage is available.
A storage failure leaves the current selection usable. Pages without a metric
strip, including Priority Policy, New import and Supported formats, omit the
switch. They keep the saved choice for the next summary.

Use a button with an accessible name for a metric that filters its records.
Use `pressed` for reversible toggles. A shortcut with zero matches is inactive
until it has matches again. An already selected filter remains removable even
if the count drops to zero. A check mark and outline indicate selection independently of urgency.
Use `Unavailable` for unknown counts and keep a confirmed zero neutral.

| Surface | Scope and next action | Follow-up |
| --- | --- | --- |
| Overview | Project and open risk signals | Import or generate evidence, review risk and open the queue. |
| Projects | Project count, open findings, import and evidence coverage | Create, select or configure a project. |
| Imports | Provider data and latest run | Start an import or open a run with its recorded context. |
| Import run | File or generated source, status and changes | Inspect the run tabs or open project-wide Triage. |
| Evidence Center | Report scope, source, snapshot and generation state | Choose a scope, generate and verify an artifact. |
| Data Sources | Provider state, freshness and snapshot | Refresh status and inspect the source inventory. |
| Finding detail | CVE, component, risk and decision | Review evidence and inspect governance. |
| Workspace Settings | Backend, provider and evidence status | Run diagnostics or inspect data sources. |
| Triage | Open or matching findings, then severity, KEV and overdue filters | Sort one column, inspect a finding, then return to the same filters. |
| Assets | Matching assets out of inventory, exposure and linked findings | Filter, group by service or inspect the linked findings. |
| Risk Acceptance | Active decisions and project-wide deadline counts | Narrow the decision register. Compare the review queue with owner totals. |
| Priority Policy | Project and saved version | Edit a priority row, review field changes, then discard or explicitly save. |

Use a named `TabsList` for in-page navigation. It wraps to the height of its
contents. Avoid fixed heights or page-specific tab styles. The mobile check
must verify the center of each tab stays clickable after wrapping. For five
short labels in a drawer, use `vpw-tab-list--compact`. Check the 3 + 2 layout
at 320px and a single row at 390px. Keep the current object's copy action in
the shared header so changing tabs preserves it.

Use `VpwTableCard` and `VpwDataTable` for both governance projections.
Each sortable field has a separate header, one labelled control and a cell.
Only the active header carries `aria-sort`. Keep IDs readable, show version
under component name and preserve quick view and full detail as separate actions.

### Policy editor

Use one `ProjectPolicyCard` on the policy route and in project configuration.
Keep priority, rule, EPSS, CVSS and SLA together. The low fallback has no
editable thresholds. Display hours and their duration side by side.
Keep the version and the consequence of saving visible. Defaults preview a
draft. Save is explicit and unavailable for an unchanged or invalid form.

### Visual acceptance

- Exercise Full and Compact in light and dark themes. Use the keyboard to
  activate a KPI, switch layouts, switch pages, reload and return to Full.
  Confirm the URL and selected records survive a layout change. Verify the
  preference in a second tab and also with browser storage blocked.
- At 320px inspect long labels, deactivated and selected filters, multi-line
  project names and missing values. Both layouts must retain the facts and
  actions. Compact should take less vertical space.
- Inspect the rendered page at 2560×1289, 1440, 1280, 714 and 390×844.
  Include a long component version, a long project name and nonzero counts.
- At 2560 compare both register edges to the shell. At 1280 inspect full
  CVE identifiers, individual header alignment and both action buttons.
- The sidebar becomes a drawer below 1280px. Below 1000px, use responsive
  register cards for the queue, inventories and supported format selector.
  Keep page selection, individual checkboxes and sort order in sync with
  the desktop table. At 1000px and 1280px, check EPSS and CVSS values
  inside the signal badges as well as the outer table width.
- At 714 verify the project controls move below the title and commands
  wrap as a group. At 390 check the first result before scrolling.
- For Assets, check 639, 640, 879 and 880px. Keep search and exposure
  together. The view selection and reset share a row, with both choices
  fully visible at 320px. Measure the switch as well as the filter bar.
- Inspect search placeholders at 320px (Risk Acceptance) and 901px
  (Triage). A page can fit while an input clips its hint.
- Exercise sorting in both directions, filter reset, keyboard focus, loading,
  errors, unavailable data, validation and draft discard in isolated tests.
- Check dark and light screenshots. Inspect deliberate changes before
  updating demo baselines. Never commit live project screenshots.

### Detail Routes

Examples: Finding detail, import run detail.

- Start with a compact identity band: id, status, primary action, key signals.
- Use tabs only when they separate distinct analyst tasks.
- Prefer key-value rows and evidence tables over repeated review cards.
- Keep sidebars factual: owner, service, state, SLA, evidence, actions.

### Wizard Routes

Examples: New import.

- Offer Quick start only before the first run. Provide one entry into the wizard.
  Use an ordered list for information about later steps that are still locked.
- Show progress once above the step. On narrow screens the four steps use
  a two-by-two grid. Give the panel an accessible heading.
- Show a picked filename once in the selection summary. File controls support
  both the picker and a drop, with the same validation and removal actions.
- Explain a blocked step beside its action. The side panel lists the chosen
  inputs. It does not infer a second status from the step number.
- Show a single review verdict before submission. Count warnings separately
  from passed checks. On failure, show the reported error once and offer one
  action for each available recovery path.

### Evidence Routes

Examples: Evidence Center, Data Sources.

- Lead with run/provider context and readiness state.
- Artifact lists, manifests, checksums, and provider snapshots should be tables
  or key-value lists.
- Use cards only for downloadable artifact objects or stateful generation
  controls.
- Do not place a second KPI/summary strip between the run/provider context and
  the primary artifact inventory. If a fact is needed before artifact review, it
  belongs in the context section; if it explains generated files, it belongs in
  the table, manifest, or artifact object.

### Settings/System Routes

Examples: Workspace Settings.

- Treat settings as a console, not a dashboard.
- Put route-level runtime status in the command/context header as badges or
  concise state labels.
- Use a single primary console surface, usually `VpwTableCard` with
  `VpwDataTable`, for workspace/runtime/provider facts.
- Prefer fact rows, tabs, and compact panels for secondary runtime detail.
- Avoid metric cards unless they summarize actual operational state that
  changes the next user action; never use static facts like local mode or
  single-user access as KPI cards.

## Component Decision Matrix

Use this matrix before adding markup to a route. If none of these rows fits,
the route probably needs a shared VPW primitive or a documented domain owner,
not another local card/header pattern.

| Need | Use | Do not use |
| --- | --- | --- |
| Page rhythm and vertical grouping | `VpwPageStack` then `VpwSection` | Route-local `div` stacks with unrelated gaps |
| Section title and optional detail | `VpwSectionHeader` | Local `h2`/`p` typography utilities |
| Route-level command/context area | `VpwCommandPanel` | A decorative hero or marketing-style header |
| Command header divider | The `VpwCommandPanel` divider in `vpw-summary.css` for summaries and `vpw-components.css` for editors | Route-local `.vpw-command-panel__header` borders or page-specific divider spacing |
| Primary register, queue, inventory, or report history | `VpwTableCard` with `VpwDataTable` | Repeated review cards for tabular records |
| Metadata, provenance, settings facts, checksums, run details | `VpwKeyValueList` or compact definition rows | A card per field |
| Operational facts | Inline count, filter button, or shared `MetricStrip` for independent facts | Repeating the same values across cards and rows |
| Facts that duplicate the route command/context section | Fold into the command/context section or remove | A second `VpwMetricStrip` immediately below the command/context section |
| Framed form, bounded tool, drawer body, or grouped facts | `VpwPanel` | Floating cards inside page sections |
| Warning, demo/sample, failed, success, or blocked state | `VpwStatusBanner` | Color-only callouts or decorative panels |
| Selectable import/source/action choice | `VpwSelectionCard` or a domain choice component | Generic cards without selected/focus state |
| Downloadable artifact object | Evidence artifact card component | Cards for every prose paragraph |
| Pure explanatory copy or local guidance rows | No card; use rows, dividers, or body copy | `Card`, `VpwPanel`, or metric surfaces |

Avoid raw `Card` unless the object is genuinely a repeated object, selectable
choice, modal/drawer content, or artifact card. If a route needs the same card
shape twice, promote it into `frontend/src/components/vpw`.

## Extending the workbench

Reuse an existing VPW wrapper for headings, panels, summaries and controls.
If a shared pattern needs to change, improve its owning component and
compare all affected routes in the browser. Keep shadow, radius and spacing
values in the shared tokens.

## Density Rules

- `AppShell` owns the route title. Its responsive sizes are in `frontend/DESIGN.md`.
- Section title: 16-20px.
- Card/object title: 14-16px.
- Body copy: 14px in work surfaces, 16px only for route-level explanation.
- Table labels use readable text. Reserve short uppercase labels for stable metadata and monospace for identifiers.
- Default vertical gap between major sections: 16-20px.
- Default border radius: 8px or less.
- Default elevation: none; rely on hairline borders.

## Anti-Patterns

- Do not create a new local hero for a normal workbench page.
- Do not style every information group as a floating card.
- Do not nest cards inside cards; use rows, dividers, key-value groups, or
  tables.
- Do not create route-local KPI wrappers like dashboard/findings/assets metric
  strips; shared VPW primitives own the visual shape.
- Avoid treating read-only counts as controls. Make filters real buttons, with
  visible focus, meaningful labels, an accurate scope and explicit reset.
- Do not stack a context strip and a summary strip when they describe the same
  selected project/run/provider state.
- Do not use large marketing headings inside route content.
- Do not use color as decoration. Severity and state colors must carry meaning.
- Do not add route-local color ladders, shadows, or radii.

## Implementation Gate

Before finishing UI work, inspect the changed route in a browser and answer:

- Does the page follow one allowed page type?
- Is the primary data surface obvious within the first viewport?
- Does each subtitle add information the user needs for a decision?
- Are metrics compact and action-relevant?
- Do the two summary layouts show the same values and retain any applied filters?
- Are headers the same scale as comparable routes?
- Are cards used only for repeated objects, tools, states, dialogs, or
  selectable choices?
- Are provider/run/evidence facts visible where decisions depend on them?
