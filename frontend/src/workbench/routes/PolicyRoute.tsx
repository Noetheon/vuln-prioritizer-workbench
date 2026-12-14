import { FolderKanban, SlidersHorizontal } from "lucide-react"
import { ProjectPolicyCard } from "../../components/projects/ProjectPolicyCard"
import { Button } from "../../components/ui/button"
import { VpwEmptyState, VpwPageStack } from "../../components/vpw"
import { Link } from "../../lib/router"
import { useWorkbenchContext } from "../WorkbenchContext"

/** The project's priority thresholds and SLA targets, as their own page. */
export function PolicyRoute() {
  const { projectListLoading, selectedProject, selectedProjectId } =
    useWorkbenchContext()

  if (!selectedProjectId || !selectedProject) {
    return (
      <VpwPageStack>
        <VpwEmptyState
          action={
            projectListLoading ? null : (
              <Button asChild size="sm" variant="outline">
                <Link to="/projects">
                  <FolderKanban aria-hidden="true" className="size-4" />
                  Open projects
                </Link>
              </Button>
            )
          }
          ariaLabel="No project selected"
          description="Each project has its own priority policy. Select or create a project first."
          icon={<SlidersHorizontal aria-hidden="true" className="size-5" />}
          title={
            projectListLoading ? "Loading projects" : "No project selected"
          }
        />
      </VpwPageStack>
    )
  }

  return (
    <VpwPageStack>
      <ProjectPolicyCard
        projectName={selectedProject.name}
        projectId={selectedProjectId}
      />
    </VpwPageStack>
  )
}
