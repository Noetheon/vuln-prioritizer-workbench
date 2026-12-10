import type {
  AnalysisRunPublic,
  ProjectRunDiffPublic,
  RunDiffFindingPublic,
} from "@/client"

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
  const label = run.filename?.trim() || `${run.input_type} upload`
  const ts = run.started_at.replace("T", " ").slice(0, 16)
  return `${label} (${run.input_type}) — ${ts} [${shortId}]`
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
