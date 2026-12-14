import {
  VpwBadge,
  VpwDataTable,
  VpwSkeletonStack,
  VpwStatusBanner,
  VpwTableCard,
  type VpwBadgeTone,
  type VpwDataTableColumn,
} from "@/components/vpw"
import { formatCacheAge, providerStaleAfterLabel } from "@/lib/provider-format"
import { FRONTEND_VERSION } from "@/lib/runtime-config"
import {
  evidenceReadiness,
  formatDateTime,
  providerHealth,
  workerHealth,
  type SettingsWorkbenchProps,
} from "./settings-workbench-model"

type SettingsWorkspaceHealthProps = Pick<
  SettingsWorkbenchProps,
  | "providerStatus"
  | "providerStatusError"
  | "providerStatusLoading"
  | "status"
  | "statusError"
>

type SettingsStateRow = {
  id: string
  label: string
  state: string
  detail: string
  signal: string
  tone: VpwBadgeTone
}

const settingsStateColumns: readonly VpwDataTableColumn<SettingsStateRow>[] = [
  {
    cell: (row) => (
      <span className="font-semibold text-sm text-[var(--vpw-text-primary)]">
        {row.label}
      </span>
    ),
    header: "Setting",
    id: "setting",
    width: "25%",
  },
  {
    cell: (row) => <VpwBadge tone={row.tone}>{row.state}</VpwBadge>,
    header: "State",
    id: "state",
    width: "16%",
  },
  {
    cell: (row) => row.detail,
    header: "Detail",
    id: "detail",
  },
  {
    cell: (row) => (
      <span className="font-mono text-xs text-[var(--vpw-text-primary)]">
        {row.signal}
      </span>
    ),
    header: "Signal",
    id: "signal",
    width: "24%",
  },
]

export function SettingsWorkspaceHealth({
  providerStatus,
  providerStatusError,
  providerStatusLoading,
  status,
  statusError,
}: SettingsWorkspaceHealthProps) {
  const errorMessage =
    providerStatus?.last_error || providerStatusError || statusError
  const rows = settingsStateRows({
    providerStatus,
    providerStatusError,
    status,
    statusError,
  })

  return (
    <VpwTableCard title="Workspace state">
      {providerStatusLoading ? (
        <VpwSkeletonStack rows={5} />
      ) : (
        <VpwDataTable
          caption="Workspace state"
          columns={settingsStateColumns}
          data={rows}
          density="comfortable"
          getRowKey={(row) => row.id}
          minWidth="820px"
        />
      )}

      {errorMessage ? (
        <div className="mt-5">
          <VpwStatusBanner title="Settings need review" tone="critical">
            {errorMessage}
          </VpwStatusBanner>
        </div>
      ) : null}
    </VpwTableCard>
  )
}

function settingsStateRows({
  providerStatus,
  providerStatusError,
  status,
  statusError,
}: Pick<
  SettingsWorkbenchProps,
  "providerStatus" | "providerStatusError" | "status" | "statusError"
>): SettingsStateRow[] {
  const provider = providerHealth(providerStatus)
  const worker = workerHealth(status)
  const evidence = evidenceReadiness(
    providerStatus,
    providerStatusError,
    statusError,
  )
  const backend = backendState(status?.status, statusError)
  return [
    {
      detail: `Frontend ${FRONTEND_VERSION}; backend ${
        status?.core_version ?? "not reported"
      }.`,
      id: "workspace-profile",
      label: "Workspace profile",
      signal: status?.schema_version ?? "Status schema not reported",
      state:
        status?.runtime_mode === "local-single-user"
          ? "Local workspace"
          : (status?.runtime_mode ?? "Local workspace"),
      tone: "success",
    },
    {
      detail: `Environment ${status?.environment ?? "not reported"}; demo workspace ${
        status?.demo_workspace_enabled ? "enabled" : "disabled"
      }.`,
      id: "access-model",
      label: "Access model",
      signal: "Role switching unavailable",
      state: "Single-user",
      tone: "info",
    },
    {
      detail: `Database ${status?.database_status ?? "not reported"}; schema ${
        status?.schema_status ?? "not reported"
      }.`,
      id: "backend-service",
      label: "Backend service",
      signal: status?.core_version
        ? `Core ${status.core_version}`
        : "Core version not reported",
      state: backend.label,
      tone: backend.tone,
    },
    {
      detail: status?.worker_last_seen_at
        ? `Last heartbeat ${formatDateTime(status.worker_last_seen_at)}.`
        : "No worker heartbeat has been reported yet.",
      id: "workflow-worker",
      label: "Workflow worker",
      signal: "Service workflow-worker",
      state: worker.label,
      tone: worker.tone,
    },
    {
      detail: providerStaleAfterLabel(providerStatus),
      id: "provider-snapshot",
      label: "Provider snapshot",
      signal: `Cache ${formatCacheAge(providerStatus?.cache_age_seconds)}`,
      state: providerStatusError ? "Unavailable" : provider.label,
      tone: providerStatusError ? "critical" : provider.tone,
    },
    {
      detail: providerStatus?.last_sync
        ? `Last provider sync ${formatDateTime(providerStatus.last_sync)}.`
        : "No provider sync timestamp has been reported.",
      id: "evidence-readiness",
      label: "Evidence readiness",
      signal: providerStatus?.snapshot_mode ?? "Snapshot mode not reported",
      state: evidence.label,
      tone: evidence.tone,
    },
  ]
}

function backendState(
  status: string | null | undefined,
  statusError: string,
): { label: string; tone: VpwBadgeTone } {
  if (statusError) {
    return { label: "Needs review", tone: "critical" }
  }
  if (!status) {
    return { label: "Checking", tone: "info" }
  }
  if (status === "ready") {
    return { label: "Ready", tone: "success" }
  }
  return { label: status, tone: "warning" }
}
