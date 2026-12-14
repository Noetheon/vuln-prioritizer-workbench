import type { ReactNode } from "react"
import type { ProjectPublic } from "@/api-client"
import { VpwCommandPanel } from "@/components/vpw"
import { DashboardContextActions } from "./DashboardContextActions"

type DashboardContextBarProps = {
  children: ReactNode
  demoWorkspaceEnabled: boolean
  demoWorkspacePending: boolean
  effectiveProjects: readonly ProjectPublic[]
  totalFindings?: number
  hasFindings: boolean
  isManagedDemoWorkspace: boolean
  onCreateProject: () => void
  onLoadDemoWorkspace: () => void
  onRefresh: () => void
  onResetDemoWorkspace: () => void
  selectedProjectId: string
}

export function DashboardContextBar({
  children,
  demoWorkspaceEnabled,
  demoWorkspacePending,
  effectiveProjects,
  totalFindings,
  hasFindings,
  isManagedDemoWorkspace,
  onCreateProject,
  onLoadDemoWorkspace,
  onRefresh,
  onResetDemoWorkspace,
  selectedProjectId,
}: DashboardContextBarProps) {
  return (
    <VpwCommandPanel
      variant="summary"
      title={
        !selectedProjectId
          ? "No project selected"
          : totalFindings == null
            ? "Risk signals"
            : `${totalFindings} total ${totalFindings === 1 ? "finding" : "findings"}`
      }
      actions={
        <DashboardContextActions
          demoWorkspaceEnabled={demoWorkspaceEnabled}
          demoWorkspacePending={demoWorkspacePending}
          hasFindings={hasFindings}
          hasProjects={effectiveProjects.length > 0}
          isManagedDemoWorkspace={isManagedDemoWorkspace}
          onCreateProject={onCreateProject}
          onLoadDemoWorkspace={onLoadDemoWorkspace}
          onRefresh={onRefresh}
          onResetDemoWorkspace={onResetDemoWorkspace}
          selectedProjectId={selectedProjectId}
        />
      }
    >
      {children}
    </VpwCommandPanel>
  )
}
