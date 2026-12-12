import type { ProviderStatusPublic, WorkbenchStatus } from "@/api-client"
import { formatCacheAge } from "@/lib/provider-format"
import { evidenceReadiness, providerHealth } from "./settings-workbench-model"

type SettingsStatusGridProps = {
  providerStatus: ProviderStatusPublic | null
  providerStatusError: string
  status: WorkbenchStatus | null
  statusError: string
}

export function SettingsStatusGrid({
  providerStatus,
  providerStatusError,
  status,
  statusError,
}: SettingsStatusGridProps) {
  const provider = providerHealth(providerStatus)
  const evidence = evidenceReadiness(
    providerStatus,
    providerStatusError,
    statusError,
  )
  return (
    <div role="status" className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
      <span>
        {statusError
          ? "Backend unavailable"
          : status
            ? "Backend connected"
            : "Checking backend…"}
      </span>
      {providerStatusError ? (
        <span>Provider status unavailable</span>
      ) : (
        provider.tone !== "success" && (
          <span>
            Provider data · {provider.label} ·{" "}
            {formatCacheAge(providerStatus?.cache_age_seconds)}
          </span>
        )
      )}
      {evidence.tone !== "success" && <span>Evidence · {evidence.label}</span>}
    </div>
  )
}
