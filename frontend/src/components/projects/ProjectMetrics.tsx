import { VpwSummaryItem } from "@/components/vpw/VpwSummaryItem"
import {
  totalOpenFindings,
  type ProjectsWorkbenchProps,
} from "./projects-workbench-model"

export function ProjectMetrics({
  projects,
  projectSummaryById,
}: Pick<ProjectsWorkbenchProps, "projects" | "projectSummaryById">) {
  if (!projects.length) return null
  const total = totalOpenFindings(projects, projectSummaryById)
  return (
    <span role="status">
      <VpwSummaryItem
        label="Open findings"
        value={total ?? "Unavailable"}
        title={
          total === null
            ? "Open count unavailable for some projects"
            : undefined
        }
      />
    </span>
  )
}
