import { Link } from "@/lib/router"
import {
  BellRing,
  DatabaseZap,
  FolderPlus,
  Import,
  RefreshCw,
  RotateCcw,
} from "lucide-react"
import type { ProviderStatusPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import type { ProviderFreshnessSummary } from "@/lib/provider-format"
import { ProviderStatusBadge } from "../risk/ProviderStatusBadge"

type DashboardContextActionsProps = {
  demoWorkspaceEnabled: boolean
  demoWorkspacePending: boolean
  hasFindings: boolean
  // Without any project the setup checklist offers "Create project".
  hasProjects: boolean
  isManagedDemoWorkspace: boolean
  onCreateProject: () => void
  onLoadDemoWorkspace: () => void
  onRefresh: () => void
  onResetDemoWorkspace: () => void
  selectedProjectId: string
}

export function DashboardContextActions({
  demoWorkspaceEnabled,
  demoWorkspacePending,
  hasFindings,
  hasProjects,
  isManagedDemoWorkspace,
  onCreateProject,
  onLoadDemoWorkspace,
  onRefresh,
  onResetDemoWorkspace,
  selectedProjectId,
}: DashboardContextActionsProps) {
  const projectSearch = selectedProjectRouteSearch(selectedProjectId)
  const canLoadDemoWorkspace =
    demoWorkspaceEnabled && !isManagedDemoWorkspace && selectedProjectId !== ""

  return (
    <>
      {selectedProjectId ? (
        <Button
          asChild
          className="w-full justify-center font-semibold sm:w-auto"
        >
          <Link search={projectSearch} to="/imports">
            <Import aria-hidden="true" data-icon="inline-start" />
            Import findings
          </Link>
        </Button>
      ) : hasProjects ? (
        <Button
          className="w-full justify-center font-semibold sm:w-auto"
          onClick={onCreateProject}
          type="button"
        >
          <FolderPlus aria-hidden="true" data-icon="inline-start" />
          Create project
        </Button>
      ) : null}
      {hasFindings ? (
        <Button
          asChild
          className="w-full justify-center sm:w-auto"
          variant="outline"
        >
          <Link search={projectSearch} to="/evidence">
            <BellRing aria-hidden="true" data-icon="inline-start" />
            Generate evidence
          </Link>
        </Button>
      ) : null}
      {isManagedDemoWorkspace ? (
        <Button
          className="w-full justify-center sm:w-auto"
          disabled={demoWorkspacePending}
          onClick={onResetDemoWorkspace}
          type="button"
          variant="outline"
        >
          <RotateCcw aria-hidden="true" data-icon="inline-start" />
          {demoWorkspacePending ? "Preparing demo" : "Reset demo"}
        </Button>
      ) : null}
      {canLoadDemoWorkspace ? (
        <Button
          className="w-full justify-center sm:w-auto"
          disabled={demoWorkspacePending}
          onClick={onLoadDemoWorkspace}
          type="button"
          variant="outline"
        >
          <DatabaseZap aria-hidden="true" data-icon="inline-start" />
          {demoWorkspacePending ? "Preparing demo" : "Load demo workspace"}
        </Button>
      ) : null}
      <Button
        aria-label="Refresh dashboard"
        className="w-full justify-center sm:w-auto"
        onClick={onRefresh}
        size="sm"
        type="button"
        variant="outline"
      >
        <RefreshCw aria-hidden="true" data-icon="inline-start" />
        Refresh
      </Button>
    </>
  )
}

export function DashboardFreshness({
  effectiveProviderStatus,
  freshness,
  providerStatusLoading,
}: {
  effectiveProviderStatus: ProviderStatusPublic | null
  freshness: ProviderFreshnessSummary
  providerStatusLoading: boolean
}) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <ProviderStatusBadge
        status={
          effectiveProviderStatus?.status ??
          (providerStatusLoading ? "loading" : "unknown")
        }
      />
      <span className="text-sm text-[var(--vpw-text-secondary)]">
        {freshness.value}
      </span>
      <span className="text-[var(--vpw-text-muted)]">/</span>
      <span className="text-xs text-[var(--vpw-text-muted)]">
        {freshness.detail}
      </span>
    </div>
  )
}
