import type { ProjectDecisionSummaryPublic, ProjectPublic } from "@/api-client"

export function openFindings(
  summary: Pick<ProjectDecisionSummaryPublic, "open_finding_count"> | null,
) {
  return summary?.open_finding_count ?? null
}

export function totalOpenFindings(
  projects: readonly Pick<ProjectPublic, "id">[],
  summaryById: Record<
    string,
    Pick<ProjectDecisionSummaryPublic, "open_finding_count">
  >,
) {
  if (!projects.length) return null
  let total = 0
  for (const project of projects) {
    const count = openFindings(summaryById[project.id] ?? null)
    if (count === null) return null
    total += count
  }
  return total
}
