import { History } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  VpwDataTable,
  VpwEmptyState,
  VpwSection,
  VpwSkeletonStack,
  VpwStatusBanner,
  VpwTableCard,
} from "@/components/vpw"
import { buildImportHistoryColumns } from "./ImportsWorkbenchHistoryColumns"
import type { ImportsWorkbenchProps } from "./imports-workbench-model"

export function RecentImports({
  onOpenDiagnostics,
  onRefreshRuns,
  onSelectRun,
  projectRuns,
  runsError,
  runsLoading,
  selectedProject,
  selectedRunId,
  selectedRunSummary,
  supportedFormats,
}: Pick<
  ImportsWorkbenchProps,
  | "onRefreshRuns"
  | "onSelectRun"
  | "projectRuns"
  | "runsError"
  | "runsLoading"
  | "selectedProject"
  | "selectedRunId"
  | "selectedRunSummary"
  | "supportedFormats"
> & {
  onOpenDiagnostics: (runId: string) => void
}) {
  const columns = buildImportHistoryColumns({
    onOpenDiagnostics,
    onSelectRun,
    selectedRunId,
    selectedRunSummary,
    supportedFormats,
  })
  const refreshDescription = runsLoading
    ? "Import runs are refreshing."
    : selectedProject
      ? undefined
      : "Select a project before refreshing imports."

  return (
    <VpwSection>
      <VpwTableCard
        actions={
          <Button
            disabled={runsLoading || !selectedProject}
            onClick={onRefreshRuns}
            size="sm"
            type="button"
            variant="outline"
          >
            Refresh
          </Button>
        }
        className="vpw-table-card--inline-actions"
        description={refreshDescription}
        title="Recent runs"
      >
        {runsError ? (
          <VpwStatusBanner title="Import runs unavailable" tone="critical">
            {runsError}
          </VpwStatusBanner>
        ) : null}
        {runsLoading ? (
          <VpwSkeletonStack rows={4} />
        ) : (
          <VpwDataTable
            caption="Recent import runs"
            columns={columns}
            data={projectRuns}
            density="compact"
            emptyState={
              <VpwEmptyState
                description="Upload a supported file to create import run history."
                icon={<History aria-hidden="true" className="h-5 w-5" />}
                title="No import runs yet"
              />
            }
            getRowKey={(run) => run.id}
            minWidth="896px"
            mobileCards="paired"
          />
        )}
      </VpwTableCard>
    </VpwSection>
  )
}
