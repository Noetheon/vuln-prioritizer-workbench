# Workbench components

The shared components compose the shadcn-compatible primitives in
`frontend/src/components/ui`. The theme and layout tokens live in
`frontend/src/styles`. Use the same components for a given task across pages.

## Summary example

```tsx
<VpwCommandPanel variant="summary" title={scope} actions={commands}>
  <MetricStrip
    aria-label="Queue signals"
    numeric
    metrics={[
      {
        label: "Overdue",
        value: count,
        icon: <Clock aria-hidden="true" />,
        tone: count ? "warning" : "neutral",
        ariaLabel: `Filter by overdue ${count}`,
        filter: {
          pressed: overdueOnly,
          onClick: toggleOverdue,
        },
      },
      {
        label: "Linked findings",
        value: linked ?? "Unavailable",
        icon: <Link2 aria-hidden="true" />,
      },
    ]}
  />
</VpwCommandPanel>
```

Use `numeric` for comparable counts. Leave it off for descriptive values such
as run identifiers. Only interactive metrics receive `filter`. Give their
buttons a descriptive name that includes the visible label. Keep the pressed
state in the feature. The shared control disables unselected zero counts
and removes their filter icon. Pass `disabled` for unavailable counts. Both
display modes read the same metric list and the same action handlers.
Use icons consistently across a strip. Keep an unmeasured value neutral.
Apply warning and critical tones only to states supported by the actual data.

`VpwStatusBanner` accepts `inline` for notices next to an existing summary.
Its `title` remains the status's accessible name. The visible body should
still make sense on its own. Leave the title visible if it distinguishes a
failure or a historical scope from the current state.

Follow the summary with filters and the table. Omit subtitle text that repeats
the total or defines the page. A different scope, a warning or a consequential
action may need a short explanation. The shell switches between Full and
Compact on summary pages. Keep the default command panel for an editor or
wizard without a summary. See `frontend/DESIGN.md` and
`frontend/VPW_PAGE_PATTERNS.md` for the visual and interaction requirements.

Use VPW wrappers for reusable Workbench structure: page containers, sections,
panels, metric cards, status/empty states, badges, toolbars, tables, and
evidence cards. Use route-local Tailwind for one-off alignment, spacing around a
specific form, or layout that is not shared across routes. If the same
route-local pattern is needed by a second route, promote it into a VPW component
or a documented domain CSS owner instead of adding a fallback stylesheet.

## Usage rules

- Use tables, filter bars, toolbars, badges, and key-value lists for scan-heavy
  read surfaces.
- Keep table workspaces as one visual system: a `VpwSectionHeader`, optional
  `VpwFilterBar`, and `VpwDataTable` should sit in the same `VpwSection` or in
  a route-specific table panel with identical padding rhythm. Do not put search
  controls in a table header unless the surface is intentionally compact, such
  as the dashboard queue preview.
- Order reusable filters by decision context: project/scope first, search next,
  domain text filters after that, then select/status/view controls, and reset or
  advanced actions at the end. This keeps matching tables from feeling randomly
  rearranged between routes.
- Use `vpw-table-actions` plus `vpw-table-action-button` for repeated table-row
  commands. Icon-only actions need an `aria-label` and tooltip; reserve text
  buttons for primary commands outside repeated table rows.
- Use fields, segmented controls, selection cards, status banners, and explicit
  action buttons for write surfaces such as decision capture, waiver review,
  report generation, and provider verification.
- Route-level KPI/status summaries should use the canonical `MetricStrip`
  adapter exported through `WorkbenchComponents.tsx`. Direct `VpwMetricStrip`
  and `VpwCompactMetric` composition is reserved for VPW primitives and
  showcase evidence, so route wrappers cannot silently drift into a second KPI
  system.
- Keep `WorkbenchComponents.tsx` as a facade. Add shared Workbench surface
  behavior to `WorkbenchSurface.tsx`, drawer/detail behavior to
  `WorkbenchDetail.tsx`, semantic badge adapters to `WorkbenchBadges.tsx`, and
  status/empty-state wrappers to `WorkbenchFeedback.tsx`.
- Keep severity and provider state visible through component tone props and
  state copy. Color alone is not enough.
- Preserve demo/sample labeling whenever showcase or seeded evidence could be
  mistaken for production evidence.
- Keep cards shallow. Do not nest VPW cards inside other VPW cards; use panels,
  dividers, or key-value lists for secondary grouping.

Installed VPW product components:

- `VpwAppFrame`
- `VpwPageContainer`
- `VpwSection`
- `VpwGrid`
- `VpwPanel`
- `VpwSectionHeader`
- `VpwMetricStrip` / `VpwCompactMetric`
- `VpwBadge`
- `VpwBreadcrumbs`
- `VpwDataTable`
- `VpwEmptyState`
- `VpwStatusBanner`
- `VpwToolbar` / `VpwToolbarGroup`
- `VpwField`
- `VpwFilterBar`
- `VpwSegmentedControl`
- `VpwSelectionCard`
- `VpwKeyValueList`
- `VpwProgress`
- `VpwTimeline`
- `VpwTokenSwatch`
- `VpwTypographySpec`
- `VpwSpacingSpec`
- `VpwElevationSpec`
- `VpwCodeBlock`
- `VpwChecksum`
- `VpwStateBlock`
- `VpwSkeletonStack`
- `VpwFindingSummaryCard`
- `VpwAssetContextCard`
- `VpwWaiverDecisionCard`
- `VpwAttackTechniqueCard`
- `VpwImportStepCard`
- `VpwReportHistoryCard`
- `VpwProviderSnapshotCard`
- `VpwEvidenceFlowCard`
- `VpwEvidenceArtifactCard`
- `VpwEvidenceManifestCard`
- `VpwExecutiveDecisionSummary`
- `VpwDesignSystemShowcase`

`VpwDesignSystemShowcase` is for evidence and review surfaces only. Do not mount
it as primary product UI unless the task explicitly asks for a design-system
page.
