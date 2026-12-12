import {
  totalOpenFindings,
  type ProjectsWorkbenchProps,
} from "./projects-workbench-model"

export function ProjectMetrics({
  projects,
  projectSummaryById,
}: Pick<ProjectsWorkbenchProps, "projects" | "projectSummaryById">) {
  if (projects.length < 2) return null
  const total = totalOpenFindings(projects, projectSummaryById)
  return (
    <p role="status" className="text-sm tabular-nums">
      {projects.length} projects ·{" "}
      {total === null
        ? "Open count unavailable for some projects"
        : `Open findings: ${total}`}
    </p>
  )
}
