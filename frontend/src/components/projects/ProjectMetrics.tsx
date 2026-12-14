import { FileCheck2, FileInput, ListChecks } from "lucide-react"
import { MetricStrip } from "@/components/vpw"
import {
  totalOpenFindings,
  evidenceState,
  type ProjectsWorkbenchProps,
} from "./projects-workbench-model"

export function ProjectMetrics({
  projects,
  projectSummaryById,
}: Pick<ProjectsWorkbenchProps, "projects" | "projectSummaryById">) {
  const total = totalOpenFindings(projects, projectSummaryById)
  const summaries = projects.map((project) => projectSummaryById[project.id])
  const complete = summaries.every(Boolean)
  const ready = summaries.filter(
    (summary) => evidenceState(summary).tone === "success",
  ).length
  const awaitingImport = summaries.filter(
    (summary) => !summary?.latest_run_id,
  ).length
  return (
    <MetricStrip
      aria-label="Project totals"
      role="status"
      numeric
      metrics={[
        {
          label: "Open findings",
          value: total ?? "Unavailable",
          icon: <ListChecks aria-hidden="true" />,
          tone: "info",
        },
        {
          label: "Awaiting import",
          value: complete ? awaitingImport : "Unavailable",
          icon: <FileInput aria-hidden="true" />,
        },
        {
          label: "Ready for evidence",
          value: complete ? ready : "Unavailable",
          icon: <FileCheck2 aria-hidden="true" />,
          tone: complete && ready ? "success" : "neutral",
        },
      ]}
    />
  )
}
