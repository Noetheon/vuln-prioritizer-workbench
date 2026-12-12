import { Plus, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { VpwSection, VpwToolbar, VpwToolbarGroup } from "@/components/vpw"
import type { ProjectsWorkbenchProps } from "./projects-workbench-model"
import { ProjectMetrics } from "./ProjectMetrics"

export function ProjectContext({
  onCreateProjectDrawerOpenChange,
  onRefreshProjects,
  projectListLoading,
  projectSummaryById,
  projects,
}: Pick<
  ProjectsWorkbenchProps,
  | "onCreateProjectDrawerOpenChange"
  | "onRefreshProjects"
  | "projectListLoading"
  | "projectSummaryById"
  | "projects"
>) {
  return (
    <VpwSection>
      <VpwToolbar label="Project actions" variant="plain">
        <VpwToolbarGroup>
          <Button
            onClick={() => onCreateProjectDrawerOpenChange(true)}
            type="button"
          >
            <Plus aria-hidden="true" data-icon="inline-start" />
            Create project
          </Button>
          <Button
            aria-label="Refresh projects"
            disabled={projectListLoading}
            onClick={onRefreshProjects}
            type="button"
            variant="outline"
          >
            <RefreshCw aria-hidden="true" data-icon="inline-start" />
            Refresh
          </Button>
        </VpwToolbarGroup>
      </VpwToolbar>
      <ProjectMetrics
        projectSummaryById={projectSummaryById}
        projects={projects}
      />
    </VpwSection>
  )
}
