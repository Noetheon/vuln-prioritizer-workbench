import { useEffect, useMemo, useState } from "react"
import { Link } from "@/lib/router"
import { formatLabel } from "@/lib/ui-copy"
import {
  RunsService,
  type AnalysisRunPublic,
  type ProjectRunDiffPublic,
  type RunDiffFindingPublic,
} from "@/client"
import { Button } from "@/components/ui/button"
import {
  VpwSegmentedControl,
  VpwBadge,
  VpwDataTable,
  type VpwDataTableColumn,
  VpwEmptyState,
  VpwField,
  VpwPanel,
  VpwSectionHeader,
  VpwSelectControl,
  VpwSkeletonStack,
  VpwStatusBanner,
} from "@/components/vpw"
import { startReportDownload } from "@/workbench/report-download"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import {
  comparableBaselineRuns,
  defaultBaselineRunId,
  diffRowsForFilter,
  formatBaselineRunOption,
  formatSignedDelta,
  serializeRunDiffCsv,
  serializeRunDiffJson,
  type RunDiffFilterKind,
} from "./run-diff-model"

type ImportRunCompareSectionProps = {
  projectId: string
  targetRunId: string
  projectRuns: readonly AnalysisRunPublic[]
}

const CHANGE_BADGE_TONE: Record<
  RunDiffFindingPublic["change"],
  "critical" | "success" | "warning" | "info" | "support"
> = {
  added: "warning",
  resolved: "success",
  escalated: "critical",
  downgraded: "info",
  unchanged: "support",
}

const CHANGE_LABEL: Record<RunDiffFindingPublic["change"], string> = {
  added: "Added",
  resolved: "Resolved",
  escalated: "Escalated",
  downgraded: "Downgraded",
  unchanged: "Unchanged",
}

export function ImportRunCompareSection({
  projectId,
  targetRunId,
  projectRuns,
}: ImportRunCompareSectionProps) {
  const candidates = useMemo(
    () => comparableBaselineRuns(projectRuns, targetRunId),
    [projectRuns, targetRunId],
  )
  const initialBaseId = useMemo(
    () => defaultBaselineRunId(projectRuns, targetRunId),
    [projectRuns, targetRunId],
  )
  const [baseRunId, setBaseRunId] = useState<string>(initialBaseId)
  const [filter, setFilter] = useState<RunDiffFilterKind>("all")
  const [diff, setDiff] = useState<ProjectRunDiffPublic | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    setBaseRunId(initialBaseId)
  }, [initialBaseId])

  useEffect(() => {
    if (!baseRunId || baseRunId === targetRunId) {
      setDiff(null)
      setError("")
      return
    }
    let cancelled = false
    setLoading(true)
    setError("")
    RunsService.diffProjectRuns({
      project_id: projectId,
      base_run_id: baseRunId,
      target_run_id: targetRunId,
    })
      .then((result) => {
        if (!cancelled) {
          setDiff(result)
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setDiff(null)
          setError(
            err instanceof Error
              ? err.message
              : "Could not load run-to-run diff.",
          )
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [baseRunId, projectId, targetRunId])

  if (candidates.length === 0) {
    return null
  }

  const current =
    diff?.project_id === projectId &&
    diff.base_run.id === baseRunId &&
    diff.target_run.id === targetRunId
      ? diff
      : null
  const summary = current?.summary
  function download(format: "csv" | "json") {
    if (!current) return
    const csv = format === "csv"
    const content = csv
      ? serializeRunDiffCsv(current, filter)
      : serializeRunDiffJson(current, filter)
    startReportDownload({
      filename: `diff-${baseRunId}-${targetRunId}-${filter}.${format}`,
      blob: new Blob([content], {
        type: csv ? "text/csv;charset=utf-8" : "application/json",
      }),
    })
  }
  const rows = diffRowsForFilter(current, filter)
  const baselineOptions = candidates.map((candidate) => ({
    label: formatBaselineRunOption(candidate),
    value: candidate.id,
  }))

  const riskChange = summary?.risk_index_delta

  const filterButtons: {
    id: RunDiffFilterKind
    label: string
    count: number
  }[] = summary
    ? [
        {
          id: "all",
          label: "All changes",
          count:
            (summary.added_count ?? 0) +
            (summary.resolved_count ?? 0) +
            (summary.escalated_count ?? 0) +
            (summary.downgraded_count ?? 0),
        },
        { id: "added", label: "Added", count: summary.added_count ?? 0 },
        {
          id: "resolved",
          label: "Resolved",
          count: summary.resolved_count ?? 0,
        },
        {
          id: "escalated",
          label: "Escalated",
          count: summary.escalated_count ?? 0,
        },
        {
          id: "downgraded",
          label: "Downgraded",
          count: summary.downgraded_count ?? 0,
        },
      ]
    : []

  return (
    <VpwPanel className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <VpwSectionHeader title="Run comparison" />
          {!loading && !error && riskChange != null ? (
            <VpwBadge
              tone={
                riskChange > 0
                  ? "warning"
                  : riskChange < 0
                    ? "success"
                    : "neutral"
              }
              overflow="wrap"
            >
              Risk index change {formatSignedDelta(riskChange, 1)}
            </VpwBadge>
          ) : null}
        </div>
        <VpwField
          className="w-full min-w-0 sm:w-80"
          htmlFor="run-diff-baseline-select"
          label="Baseline run"
        >
          <VpwSelectControl
            ariaLabel="Baseline run"
            id="run-diff-baseline-select"
            onValueChange={setBaseRunId}
            options={baselineOptions}
            value={baseRunId}
          />
        </VpwField>
      </div>

      {loading ? <VpwSkeletonStack rows={4} /> : null}

      {error ? (
        <VpwStatusBanner title="Run comparison unavailable" tone="critical">
          {error}
        </VpwStatusBanner>
      ) : null}

      {!loading && !error && summary ? (
        <>
          <div className="flex min-w-0 flex-wrap items-center justify-between gap-3">
            <VpwSegmentedControl
              className="min-w-0 max-w-full flex-wrap [&>button]:grow"
              label="Filter diff changes"
              options={filterButtons.map((btn) => ({
                value: btn.id,
                label: `${btn.label} (${btn.count})`,
              }))}
              value={filter}
              onChange={(v) => setFilter(v as RunDiffFilterKind)}
            />
            {rows.length > 0 ? (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm text-muted-foreground">Export</span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  aria-label="Export diff as CSV"
                  onClick={() => download("csv")}
                >
                  CSV
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  aria-label="Export diff as JSON"
                  onClick={() => download("json")}
                >
                  JSON
                </Button>
              </div>
            ) : null}
          </div>
          {rows.length === 0 ? (
            <VpwEmptyState
              description="No findings match the selected change category between these two runs."
              title="No finding changes"
            />
          ) : (
            <div className="grid min-w-0 gap-3">
              {rows.length > 50 ? (
                <p className="border-b border-border bg-muted/30 px-3 py-1.5 text-xs text-muted-foreground">
                  Showing first 50 of {rows.length} changed findings. Exports
                  include every matching change.
                </p>
              ) : null}
              <VpwDataTable
                caption="Changes from baseline"
                columns={runChangeColumns(projectId)}
                data={rows.slice(0, 50)}
                density="compact"
                getRowKey={(row) => `${row.change}-${row.finding_id}`}
                minWidth="0"
                tableClassName="table-fixed"
              />
            </div>
          )}
        </>
      ) : null}
    </VpwPanel>
  )
}

function runChangeColumns(
  projectId: string,
): readonly VpwDataTableColumn<RunDiffFindingPublic>[] {
  const projectSearch = selectedProjectRouteSearch(projectId)
  return [
    {
      header: "CVE",
      id: "cve",
      width: "18%",
      cell: (row) => (
        <Link
          className="font-mono text-xs text-primary underline-offset-4 hover:underline"
          params={{ findingId: row.finding_id }}
          search={projectSearch}
          to="/findings/$findingId"
        >
          {row.cve_id}
        </Link>
      ),
    },
    {
      header: "Change",
      id: "change",
      width: "15%",
      cell: (row) => (
        <VpwBadge overflow="wrap" tone={CHANGE_BADGE_TONE[row.change]}>
          {CHANGE_LABEL[row.change]}
        </VpwBadge>
      ),
    },
    {
      header: "Priority",
      id: "priority",
      width: "17%",
      cell: (row) =>
        row.base_priority &&
        row.target_priority &&
        row.base_priority !== row.target_priority
          ? `${formatLabel(row.base_priority)} → ${formatLabel(row.target_priority)}`
          : formatLabel(row.target_priority ?? row.base_priority ?? "—"),
    },
    {
      header: "Risk delta",
      id: "delta",
      width: "13%",
      cell: (row) => (
        <span className="font-mono text-xs">
          {formatSignedDelta(row.risk_score_delta, 1)}
        </span>
      ),
    },
    {
      header: "Action",
      id: "action",
      width: "37%",
      cell: (row) => (
        <span className="text-sm text-[var(--vpw-text-secondary)]">
          {row.recommended_action ?? "—"}
        </span>
      ),
    },
  ]
}
