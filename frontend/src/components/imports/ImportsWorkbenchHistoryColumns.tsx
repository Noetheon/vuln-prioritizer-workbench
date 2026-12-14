import type { AnalysisRunPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import {
  MetaTag,
  SourceMark,
  StatusLozenge,
  type VpwDataTableColumn,
} from "@/components/vpw"
import { runStatusLabel } from "@/lib/risk-format"
import { ImportRunActions } from "./ImportsWorkbenchHistoryActions"
import {
  formatDateTime,
  formatDisplayType,
  type ImportsWorkbenchProps,
  runCount,
  runFileLabel,
  runSourceFile,
} from "./imports-workbench-model"
import { RunFileName } from "./RunFileName"

type BuildImportHistoryColumnsArgs = Pick<
  ImportsWorkbenchProps,
  "onSelectRun" | "selectedRunId" | "selectedRunSummary" | "supportedFormats"
> & {
  onOpenDiagnostics: (runId: string) => void
}

export function buildImportHistoryColumns({
  onOpenDiagnostics,
  onSelectRun,
  selectedRunId,
  selectedRunSummary,
  supportedFormats,
}: BuildImportHistoryColumnsArgs): VpwDataTableColumn<AnalysisRunPublic>[] {
  function findingsLabel(run: AnalysisRunPublic) {
    if (selectedRunId === run.id && selectedRunSummary) {
      const count =
        selectedRunSummary.finding_count ??
        (selectedRunSummary.created_findings ?? 0) +
          (selectedRunSummary.updated_findings ?? 0)
      return String(count)
    }
    const count = runCount(run, "finding_count")
    return typeof count === "number" ? String(count) : "Open for counts"
  }

  function runNumber(
    run: AnalysisRunPublic,
    key:
      | "created_findings"
      | "updated_findings"
      | "resolved_findings"
      | "reopened_findings"
      | "ignored_lines",
  ) {
    if (selectedRunId === run.id && selectedRunSummary) {
      const value = selectedRunSummary[key]
      return typeof value === "number" ? value : 0
    }
    return runCount(run, key)
  }

  return [
    {
      id: "run",
      header: "Run",
      cell: (run) => (
        <div className="min-w-0">
          <Button
            className="h-auto p-0 font-mono text-sm"
            data-vpw-visual-mask="true"
            onClick={() => onSelectRun(run.id)}
            type="button"
            variant="link"
          >
            {run.id.slice(0, 8)}
          </Button>
          <span className="vpw-table-subtext text-balance">
            {formatDateTime(run.started_at)}
          </span>
        </div>
      ),
    },
    {
      id: "source",
      header: "Source",
      mobileFullWidth: true,
      cell: (run) => (
        <div className="flex min-w-0 flex-col gap-1">
          <span className="text-balance font-medium text-[var(--vpw-text-primary)]">
            <RunFileName name={runFileLabel(run)} />
          </span>
          {runSourceFile(run) ? (
            <MetaTag
              label={formatDisplayType(run.input_type, supportedFormats)}
            />
          ) : null}
        </div>
      ),
    },
    {
      id: "status",
      header: "Status",
      cell: (run) => (
        <StatusLozenge
          density="compact"
          label={runStatusLabel(run.status)}
          status={run.status}
        />
      ),
    },
    {
      id: "findings",
      header: "Findings",
      cell: findingsLabel,
    },
    {
      id: "created",
      header: "Created",
      cell: (run) => runNumber(run, "created_findings"),
    },
    {
      id: "updated",
      header: "Updated",
      cell: (run) => runNumber(run, "updated_findings"),
    },
    {
      id: "resolved",
      header: "Resolved",
      cell: (run) => {
        const reopened = runNumber(run, "reopened_findings")
        return (
          <div className="min-w-0">
            {runNumber(run, "resolved_findings")}
            {reopened > 0 ? (
              <span className="vpw-table-subtext text-balance">
                {reopened} reopened
              </span>
            ) : null}
          </div>
        )
      },
    },
    {
      id: "ignored",
      header: "Ignored",
      cell: (run) => runNumber(run, "ignored_lines"),
    },
    {
      id: "provider",
      header: "Provider",
      mobileFullWidth: true,
      cell: (run) =>
        run.provider_snapshot_id ? (
          <span data-vpw-visual-mask="true" title={run.provider_snapshot_id}>
            <SourceMark
              label={shortSnapshotLabel(run.provider_snapshot_id)}
              source="provider"
            />
          </span>
        ) : (
          <span className="text-[var(--vpw-text-muted)]">Current</span>
        ),
    },
    {
      id: "actions",
      header: "Actions",
      className: "text-right",
      headerClassName: "text-right",
      cell: (run) => (
        <ImportRunActions onOpenDiagnostics={onOpenDiagnostics} run={run} />
      ),
    },
  ]
}

function shortSnapshotLabel(value: string) {
  const trimmed = value.trim()
  if (trimmed.length <= 12) return trimmed
  return `${trimmed.slice(0, 8)}...`
}
