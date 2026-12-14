import type {
  AnalysisRunPublic,
  ProjectRunDiffPublic,
  RunDiffFindingPublic,
} from "@/client"
import { formatDateTime } from "../../lib/date-format.ts"

export type RunDiffFilterKind =
  | "all"
  | "added"
  | "resolved"
  | "escalated"
  | "downgraded"

export function comparableBaselineRuns(
  projectRuns: readonly AnalysisRunPublic[],
  targetRunId: string,
): AnalysisRunPublic[] {
  return projectRuns
    .filter(
      (run) =>
        run.id !== targetRunId &&
        run.input_type !== "project_state" &&
        run.input_type !== "reevaluation",
    )
    .sort(
      (a, b) =>
        new Date(b.started_at).getTime() - new Date(a.started_at).getTime(),
    )
}

export function defaultBaselineRunId(
  projectRuns: readonly AnalysisRunPublic[],
  targetRunId: string,
): string {
  const candidates = comparableBaselineRuns(projectRuns, targetRunId)
  if (candidates.length === 0) return ""
  const targetRun = projectRuns.find((run) => run.id === targetRunId)
  if (targetRun) {
    const targetTime = new Date(targetRun.started_at).getTime()
    const previous = candidates.find(
      (run) => new Date(run.started_at).getTime() <= targetTime,
    )
    if (previous) return previous.id
  }
  return candidates[0].id
}

export function formatBaselineRunOption(run: AnalysisRunPublic): string {
  const shortId = run.id.slice(0, 8)
  const filename = run.filename?.trim()
  const label = filename
    ? `${filename} (${run.input_type})`
    : `${run.input_type} upload`
  return `${label} — ${formatDateTime(run.started_at)} [${shortId}]`
}

export function diffRowsForFilter(
  diff: ProjectRunDiffPublic | null,
  filter: RunDiffFilterKind,
): RunDiffFindingPublic[] {
  if (!diff) return []
  const added = diff.added ?? []
  const resolved = diff.resolved ?? []
  const escalated = diff.escalated ?? []
  const downgraded = diff.downgraded ?? []
  if (filter === "added") return added
  if (filter === "resolved") return resolved
  if (filter === "escalated") return escalated
  if (filter === "downgraded") return downgraded
  return [...escalated, ...added, ...downgraded, ...resolved]
}

export function formatSignedDelta(
  value: number | null | undefined,
  digits = 1,
): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "n/a"
  if (value === 0) return digits > 0 ? "0.0" : "0"
  const formatted =
    digits > 0 ? Math.abs(value).toFixed(digits) : String(Math.abs(value))
  return value > 0 ? `+${formatted}` : `-${formatted}`
}

const diffColumns = [
  "change",
  "cve_id",
  "finding_id",
  "dedup_key",
  "base_priority",
  "target_priority",
  "base_status",
  "target_status",
  "base_risk_score",
  "target_risk_score",
  "risk_score_delta",
  "base_in_kev",
  "target_in_kev",
  "recommended_action",
] as const satisfies readonly (keyof RunDiffFindingPublic)[]

function csvField(value: string | number | boolean | null | undefined): string {
  if (value == null) return ""
  // Keep typed numbers numeric. Untrusted text must not become a spreadsheet expression.
  if (typeof value !== "string") return String(value)
  const safe = /^\s*[=+@-]|^[\t\r\n]/u.test(value) ? `'${value}` : value
  return `"${safe.replaceAll('"', '""')}"`
}

export function serializeRunDiffCsv(
  diff: ProjectRunDiffPublic,
  filter: RunDiffFilterKind,
): string {
  const scope = [diff.project_id, diff.base_run.id, diff.target_run.id, filter]
  const header = [
    "project_id",
    "base_run_id",
    "target_run_id",
    "filter",
    ...diffColumns,
  ]
  const lines = diffRowsForFilter(diff, filter).map((row) =>
    [...scope, ...diffColumns.map((column) => row[column])]
      .map(csvField)
      .join(","),
  )
  return [header.join(","), ...lines, ""].join("\r\n")
}

export function serializeRunDiffJson(
  diff: ProjectRunDiffPublic,
  filter: RunDiffFilterKind,
): string {
  return JSON.stringify(
    {
      project_id: diff.project_id,
      base_run: diff.base_run,
      target_run: diff.target_run,
      filter,
      comparison_summary: diff.summary,
      changes: diffRowsForFilter(diff, filter),
    },
    null,
    2,
  )
}
