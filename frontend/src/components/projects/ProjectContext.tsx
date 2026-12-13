import { Plus, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { VpwSection, VpwCommandPanel } from "@/components/vpw"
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
      <VpwCommandPanel
        variant="summary"
        title={
          projectListLoading
            ? "Loading projects…"
            : `${projects.length} ${projects.length === 1 ? "project" : "projects"}`
        }
        actions={
          <>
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
          </>
        }
      >
        {!projectListLoading && projects.length > 0 && (
          <ProjectMetrics
            projectSummaryById={projectSummaryById}
            projects={projects}
          />
        )}
      </VpwCommandPanel>
    </VpwSection>
  )
}
