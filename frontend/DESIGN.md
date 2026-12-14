# Workbench design guidelines

Analysts compare findings, record decisions and export the evidence behind
them. The interface should keep that work visible when the project changes,
a filter narrows the queue or the window shrinks.

Use `frontend/VPW_PAGE_PATTERNS.md` to choose a page structure and
`frontend/src/components/vpw/README.md` to select its components.
The Evidence Center is the reference for the summary, including the divider,
the grouping of actions and the relative weight of labels and values.
Check design decisions against the rendered workbench in both modes.

## Product principles

- Use theme tokens in light and dark modes.
- Make tables, evidence and decision fields easy to scan by column.
- Show which actions edit a record, filter a list or generate evidence.
- Pair severity colors with explicit labels.
- Separate actions from the facts they act on.
- Name the evidence, its age, the owner and the next step when relevant.

## Editing for analyst decisions

Write interface labels, instructions, and status messages in English. Use
the shared date formatters for English dates in the browser's time zone.
Preserve user input, source evidence, filenames, and machine-readable
timestamps as supplied.

The shell owns the route title. Add a section name only when it distinguishes
a new task. Use ordinary text for service names, owners and counts. Use tags for
meaningful states and pair color with text. Keep icon actions named and keyboard
accessible. Use technical type for CVEs, hashes and references.

| Avoid | Prefer |
|---|---|
| Register / Asset register / 2 assets match the current project and filters | 2 of 5 assets above a labeled table |
| 1 project available in the local workbench | 1 project as the scope, then the directory |
| A title, its paraphrase and an identical eyebrow | A single named region with the next action |
| Findings returned by the existing project findings API | Findings for api-01 |
| Operational settings expressed as rows | Omit the sentence and show the actual worker state |
| Evidence state / Generation readiness | Ready to generate, with report scope |
| 1 assets / 2 finding(s) | 1 asset / 2 findings, or numbers under labeled columns |

Sparse projects need selection and an import path. Dense triage queues need
scoped counts, shortcuts and evidence. Preserve qualifications about missing,
stale or partial data in both. Show zero only when the data confirms zero.

## Visual Principles

1. Use light canvas discipline.
   App ground is quiet and slightly cool. Cards stay white, panels stay
   near-white, and borders do most of the separation. Avoid dark hero blocks,
   large gradients, decorative orbs, and photo-led layouts.

2. Make risk scannable before it is dramatic.
   Critical, warning, success, info, and support tones should appear as badges,
   state banners, progress bars, and restrained accents. A full surface should
   turn critical only when the whole object is a critical state.

3. Keep analyst density.
   Default table rows, toolbar groups, filters, cards, and key-value lists must
   support comparison across many findings. Avoid oversized headings inside
   route content and avoid card stacks that hide tabular relationships.

4. Show provenance and write state.
   Read surfaces should expose provider snapshot, generated time, source,
   checksum, owner, and evidence confidence. Write surfaces should expose draft,
   reviewed, accepted, blocked, verified, and demo/sample states.

5. Prefer reusable VPW primitives.
   Shared structure belongs in `frontend/src/components/vpw` and shared styling
   belongs in `frontend/src/styles/vpw-components.css`. Use
   `frontend/src/styles/vpw-summary.css` for the shell header, shared commands
   and metrics. Keep domain styles for behavior specific to one workflow.

## Token Mapping

Use the installed VPW variables from `frontend/src/styles/tokens.css`.

- Canvas: `--vpw-bg-app`
- Page: `--vpw-bg-page`
- Card: `--vpw-bg-card`
- Panel: `--vpw-bg-panel`
- Border: `--vpw-border-default`, `--vpw-border-subtle`,
  `--vpw-border-strong`
- Text: `--vpw-text-primary`, `--vpw-text-secondary`, `--vpw-text-muted`
- Focus: `--vpw-focus-ring`
- Primary action: `--primary` / `--vpw-text-primary` with
  `--primary-foreground`
- Link, focus, and informational state: `--vpw-blue`
- Evidence/security accent: `--vpw-teal`
- Success: `--vpw-green`
- Warning: `--vpw-amber`
- Critical/destructive: `--vpw-red`
- Support/context: `--vpw-violet` mapped to a cool slate support tone, not
  purple.
- Chart severity: `--vpw-chart-critical`, `--vpw-chart-high`,
  `--vpw-chart-medium`, `--vpw-chart-low`
- Chart rankings and trend: `--vpw-chart-risk`, `--vpw-chart-trend`,
  `--vpw-chart-grid`
  Use a clearer cobalt/cyan chart accent set for analytical energy; avoid
  charcoal-only bars and avoid returning to purple.
- Ranked entity charts: `--vpw-chart-rank-1` through `--vpw-chart-rank-5`.
  Use this ordered cool palette for Top Services/Assets so repeated critical
  services do not collapse into a single solid severity color.
- Radius: `--vpw-radius-sm`, `--vpw-radius-md`, `--vpw-radius-lg`,
  `--vpw-radius-xl`, `--vpw-radius-pill`
- Elevation: `--vpw-shadow-0`, `--vpw-shadow-1`, `--vpw-shadow-2`,
  `--vpw-shadow-3`

Text-bearing secondary and semantic tokens are AA-adjusted from the source
palette. Do not use quieter decorative grays or bright semantic accents for
small text on white surfaces.

Do not introduce parallel color constants in route code. If the current token
set cannot express a required product state, document the gap before adding any
new token in a separate token-owned change.

## Type And Density

Use the existing Inter/system stack. Keep letter spacing at `0` unless the
existing VPW class already defines uppercase labels. Use compact type inside
work surfaces:

- `AppShell` uses a semibold route title at 1.125rem below 36rem,
  1.25rem up to the 40rem breakpoint and 1.625rem from there.
- Section title: 16-20px, semibold.
- Card title: 14-16px, semibold.
- Body: 14px for dense product copy, 16px for explanatory route copy.
- Table headers and filter labels use sentence case, the shared sans face and
  `--vpw-label-size` (13px). Compact queue headers and mobile field labels
  may use 12px. Keep uppercase for short stable metadata.
- Mono: CVE IDs, checksums, manifest paths, run IDs, and provider identifiers.

Avoid viewport-scaled typography. Text must wrap cleanly inside buttons, cards,
tables, sidebars, banners, and mobile panels.

## Layout

- Use `VpwPageContainer` for the route content boundary.
- Use `VpwSection`, `VpwGrid`, `VpwPanel`, and `VpwSectionHeader` for repeated
  page rhythm.
- Use `frontend/VPW_PAGE_PATTERNS.md` to choose the page type before adding
  route-local markup.
- Keep cards at 8px radius or less unless an existing VPW wrapper maps to a
  token with the same value.
- Use full-width unframed route sections. Cards are for repeated objects,
  panels, states, dialogs, and framed tools.
- Keep filter/search/action toolbars adjacent to the data they modify.
- On mobile, preserve task order: summary, filters/actions, primary list,
  selected item details, evidence or history.
- Do not nest cards inside cards. Use panels, dividers, or key-value lists for
  secondary grouping inside a card.

### Summary density

Use a single `VpwCommandPanel` with `variant="summary"` for the heading, actions
and metric strip. Full separates commands from softly tinted tiles with one
horizontal divider. Compact preserves the divider and replaces tile fills with
vertical rules between values. Numeric labels sit beside their values in
Compact. Textual evidence can keep a second line. Keep the same data, links,
warnings, hit targets and focus order in both modes. Keep explanatory copy
only where it changes an operator decision. Do not duplicate counts under
table headings or repeat an eyebrow as the section title.

The shell owns the Full and Compact switch. Store only the preference locally.
Use `styles/vpw-summary.css` for the frame, separators and container queries.
Keep layout changes independent of record selection, filters and policy drafts.

## Shared layout tokens

| Token | Owner and use |
| --- | --- |
| `--vpw-container-max`, `--vpw-container-padding` | AppShell aligns the title and every work surface to the same edges. |
| `--vpw-work-gap` | Page stack and adjacent tools, 14–20px. |
| `--vpw-command-inset` | Shared register inset, 14–20px with a compact phone override. |
| `--vpw-summary-gap`, `--vpw-summary-height` | Gutter and minimum tile height. Compact reduces both. |
| `--vpw-summary-divider` | Boundary between commands and facts. |
| `--vpw-summary-value-size` | Numeric hierarchy in Full and Compact. |
| `--vpw-action-height` | 36px minimum for primary commands. Labels can wrap when space is limited. |
| `--vpw-label-size` | Table headings, filters and compact commands. |
| `--vpw-bg-card`, `--vpw-bg-panel`, `--vpw-border-default` | Panel, contextual inset and separator in either color scheme. |
| `--vpw-bg-warning`, `--vpw-bg-critical` | Meaningful counts with a readable label and value. Zero stays neutral. |

Use `styles/tokens.css` for theme values, `styles/layout-tokens.css` for
responsive space, and `styles/vpw-components.css` for shared behavior.
Resolve widths from the containing pane. Keep form inputs proportional to
their data and allow only the table region to scroll horizontally.
A pinned action column needs separation only while content can pass beneath it.

## Read/Write Analyst Patterns

Read patterns:

- Finding summary: CVE, priority, exploit signal, affected asset, owner,
  current status, and recommended next action.
- Evidence manifest: generated time, run ID, sources, checksum, file list, and
  demo/production distinction.
- Provider freshness: source, snapshot age, status, and fallback mode.
- ATT&CK context: reviewed mapping, tactic, technique, and confidence.

Write patterns:

- Decision capture: recommendation, owner, due date, waiver state, and review
  note.
- Filters: priority, KEV, EPSS range, asset exposure, owner, status, and source
  freshness.
- Report actions: generate, verify, download, and copy/checksum controls with
  visible busy, success, blocked, and demo states.
- Risk acceptance requires an owner, a reason and an expiry date. Keep
  the optional review date distinct from expiry. Show missing approval or
  ticket references as incomplete evidence.

Controls should use recognizable icons where useful, especially generate,
download, refresh, verify, search, filter, copy, and external-link actions.
Do not replace standard controls with explanatory text blocks.

## Components

Use VPW wrappers for:

- App frame previews and page containers.
- Sections, grids, panels, section headers, metric cards, badges, breadcrumbs.
- Toolbars, filter bars, fields, segmented controls, selection cards.
- Data tables, empty states, status banners, skeletons, state blocks.
- Finding, asset, waiver, ATT&CK, import, provider, report, and evidence cards.
- Foundation specs and design-system showcase evidence.

Use shadcn primitives through the existing VPW wrappers or local composition
when the primitive is genuinely route-specific. Promote duplicated route-local
patterns into a VPW component in a separate component-owned change.

## State Language

Allowed product tones:

- `critical`: exploited, destructive, blocked, failed verification.
- `warning`: demo/sample, stale provider, waiver review, incomplete evidence.
- `success`: verified, fresh, complete, generated, accepted import.
- `info`: neutral system context, snapshot mode, queued work.
- `support`: secondary analytical context, ATT&CK, report metadata.
- `neutral`: default inactive, unfiltered, not yet reviewed.

Demo/sample data must be visibly labeled. Do not present generated examples as
production evidence.

## Accessibility And Interaction

- Every interactive element needs a visible focus state from `--vpw-focus-ring`
  or the shadcn token bridge.
- Tables must remain horizontally scrollable instead of crushing columns.
- Icons inside buttons need accessible names from the button text, tooltip, or
  `aria-label`.
- Color cannot be the only status signal; pair tone with labels or state copy.
- Busy, disabled, empty, error, and success states must preserve layout size to
  avoid jitter during analyst workflows.

## Do Not

- Keep documentation-only changes separate from changes to behavior.
- Do not introduce decorative gradients, blobs, bokeh, photo heroes, oversized
  marketing hero sections, or one-note purple/blue palettes.
- Do not style every surface as a card. Prefer clear information hierarchy.
- Do not hide write actions behind prose. Use controls with explicit states.
