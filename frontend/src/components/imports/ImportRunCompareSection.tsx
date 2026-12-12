import { useEffect, useMemo, useState } from "react"
import { Link } from "@/lib/router"
import {
  RunsService,
  type AnalysisRunPublic,
  type ProjectRunDiffPublic,
  type RunDiffFindingPublic,
} from "@/client"
import { Button } from "@/components/ui/button"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  MetricStrip,
  type MetricStripMetric,
  VpwBadge,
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
  const projectSearch = selectedProjectRouteSearch(projectId)
  const baselineOptions = candidates.map((candidate) => ({
    label: formatBaselineRunOption(candidate),
    value: candidate.id,
  }))

  const metrics: MetricStripMetric[] = summary
    ? [
        {
          label: "Added CVEs",
          tone: (summary.added_count ?? 0) > 0 ? "warning" : "support",
          value: `+${summary.added_count ?? 0}`,
        },
        {
          label: "Resolved CVEs",
          tone: (summary.resolved_count ?? 0) > 0 ? "success" : "support",
          value: `-${summary.resolved_count ?? 0}`,
        },
        {
          label: "Escalated",
          tone: (summary.escalated_count ?? 0) > 0 ? "critical" : "support",
          value: summary.escalated_count ?? 0,
        },
        {
          label: "Downgraded",
          tone: (summary.downgraded_count ?? 0) > 0 ? "info" : "support",
          value: summary.downgraded_count ?? 0,
        },
        {
          label: "Risk index delta",
          tone:
            (summary.risk_index_delta ?? 0) > 0
              ? "warning"
              : (summary.risk_index_delta ?? 0) < 0
                ? "success"
                : "support",
          value: formatSignedDelta(summary.risk_index_delta, 1),
        },
      ]
    : []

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
        <VpwSectionHeader
          description="Compare findings and priority changes in this run against an earlier baseline run in the same project."
          title="Compare against baseline run"
        />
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
          <MetricStrip metrics={metrics} minCardWidth="9rem" />

          <fieldset
            aria-label="Filter diff changes"
            className="m-0 flex flex-wrap gap-2 border-0 p-0"
          >
            {filterButtons.map((btn) => (
              <Button
                key={btn.id}
                aria-pressed={filter === btn.id}
                onClick={() => setFilter(btn.id)}
                size="sm"
                type="button"
                variant={filter === btn.id ? "default" : "outline"}
              >
                {btn.label} ({btn.count})
              </Button>
            ))}
          </fieldset>

          {rows.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm text-muted-foreground">
                Export {rows.length} {filter === "all" ? "" : filter}{" "}
                {rows.length === 1 ? "change" : "changes"}
              </span>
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
          {rows.length === 0 ? (
            <VpwEmptyState
              description="No findings match the selected change category between these two runs."
              title="No finding changes"
            />
          ) : (
            <div className="overflow-x-auto rounded-md border border-border">
              {rows.length > 50 ? (
                <p className="border-b border-border bg-muted/30 px-3 py-1.5 text-xs text-muted-foreground">
                  Showing first 50 of {rows.length} changed findings. Exports
                  include every matching change.
                </p>
              ) : null}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Change</TableHead>
                    <TableHead>CVE</TableHead>
                    <TableHead>Priority</TableHead>
                    <TableHead>Risk delta</TableHead>
                    <TableHead>Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.slice(0, 50).map((row) => {
                    const priorityText =
                      row.base_priority && row.target_priority
                        ? `${row.base_priority.toUpperCase()} -> ${row.target_priority.toUpperCase()}`
                        : (
                            row.target_priority ??
                            row.base_priority ??
                            "-"
                          ).toUpperCase()
                    return (
                      <TableRow key={`${row.change}-${row.finding_id}`}>
                        <TableCell>
                          <VpwBadge tone={CHANGE_BADGE_TONE[row.change]}>
                            {CHANGE_LABEL[row.change]}
                          </VpwBadge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          <Link
                            className="text-primary underline-offset-4 hover:underline"
                            params={{ findingId: row.finding_id }}
                            search={projectSearch}
                            to="/findings/$findingId"
                          >
                            {row.cve_id}
                          </Link>
                        </TableCell>
                        <TableCell className="text-xs font-medium">
                          {priorityText}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {formatSignedDelta(row.risk_score_delta, 1)}
                        </TableCell>
                        <TableCell className="max-w-[28rem] whitespace-normal break-words text-xs text-muted-foreground">
                          {row.recommended_action ?? "-"}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </>
      ) : null}
    </VpwPanel>
  )
}
