import { Database, FileCheck2, Server } from "lucide-react"
import { MetricStrip } from "@/components/vpw"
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
    <MetricStrip
      role="status"
      aria-label="Connection status"
      metrics={[
        {
          label: "Backend",
          value: statusError
            ? "Unavailable"
            : status
              ? "Connected"
              : "Checking…",
          tone: statusError ? "critical" : status ? "success" : "neutral",
          icon: <Server aria-hidden="true" />,
        },
        {
          label: "Provider data",
          value: providerStatusError ? "Unavailable" : provider.label,
          description:
            !providerStatusError && providerStatus?.cache_age_seconds != null
              ? `${formatCacheAge(providerStatus.cache_age_seconds)} old`
              : undefined,
          tone: providerStatusError ? "critical" : provider.tone,
          icon: <Database aria-hidden="true" />,
        },
        {
          label: "Evidence",
          value: evidence.label,
          tone: evidence.tone,
          icon: <FileCheck2 aria-hidden="true" />,
        },
      ]}
    />
  )
}
