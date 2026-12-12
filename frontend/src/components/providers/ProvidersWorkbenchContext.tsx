import { Link } from "@/lib/router"
import {
  Activity,
  Database,
  FileCheck2,
  FileText,
  LockKeyhole,
  Signal,
} from "lucide-react"
import type { ReactNode } from "react"
import type { ProviderStatusPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import {
  VpwCommandPanel,
  MetricStrip,
  type MetricStripMetric,
  type VpwCompactTone,
  VpwPanel,
  VpwSection,
  VpwSkeletonStack,
  VpwStatusBanner,
  VpwToolbar,
  VpwToolbarGroup,
} from "@/components/vpw"
import { providerDataState } from "@/lib/provider-format"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import {
  evidenceReadinessLabel,
  evidenceReadinessCardTone,
  providerFreshnessLabel,
  providerFreshnessTone,
  providerHealthLabel,
  providerHealthTone,
  type ProvidersWorkbenchProps,
  snapshotModeLabel,
} from "./providers-workbench-model"

type ProviderStatusAlertsProps = Pick<
  ProvidersWorkbenchProps,
  "providerStatusError" | "providerStatusLoading"
> & {
  providerStatus: ProviderStatusPublic | null
}

function ProviderContextItem({
  detail,
  icon,
  label,
  tone,
  value,
}: {
  detail: string
  icon: ReactNode
  label: string
  tone: VpwCompactTone
  value: string
}): MetricStripMetric {
  return {
    description: detail,
    icon,
    label,
    tone,
    value,
  }
}

export function ProvidersContext({
  onRefreshProviderStatus,
  providerStatus,
  providerStatusLoading,
  selectedProjectId,
}: ProvidersWorkbenchProps) {
  const evidenceReadiness = evidenceReadinessLabel(providerStatus)
  const projectSearch = selectedProjectRouteSearch(selectedProjectId)
  const snapshotTone: VpwCompactTone = providerStatus?.snapshot
    .locked_provider_data
    ? "support"
    : "info"
  const metrics: MetricStripMetric[] = [
    ProviderContextItem({
      detail: "Provider signals for prioritization",
      icon: <Signal aria-hidden="true" />,
      label: "Provider health",
      tone: providerHealthTone(providerStatus),
      value: providerHealthLabel(providerStatus),
    }),
    ProviderContextItem({
      detail: "Stored cache age and sync state",
      icon: <Database aria-hidden="true" />,
      label: "Freshness",
      tone: providerFreshnessTone(providerStatus),
      value: providerFreshnessLabel(providerStatus),
    }),
    ProviderContextItem({
      detail: "Replay behavior for reports",
      icon: <LockKeyhole aria-hidden="true" />,
      label: "Snapshot",
      tone: snapshotTone,
      value: snapshotModeLabel(providerStatus),
    }),
    ProviderContextItem({
      detail: "Report artifact metadata",
      icon: <FileCheck2 aria-hidden="true" />,
      label: "Evidence readiness",
      tone: evidenceReadinessCardTone(providerStatus),
      value: evidenceReadiness,
    }),
  ]

  return (
    <VpwSection>
      <VpwCommandPanel
        className="providers-context-panel"
        actions={
          <VpwToolbar label="Provider actions" variant="plain">
            <VpwToolbarGroup>
              <Button
                aria-busy={providerStatusLoading}
                disabled={providerStatusLoading}
                onClick={onRefreshProviderStatus}
                type="button"
              >
                <Activity aria-hidden="true" data-icon="inline-start" />
                Refresh status
              </Button>
              <Button asChild variant="outline">
                <Link search={projectSearch} to="/evidence">
                  <FileText aria-hidden="true" data-icon="inline-start" />
                  Open Evidence Center
                </Link>
              </Button>
            </VpwToolbarGroup>
          </VpwToolbar>
        }
        description={
          providerStatus?.snapshot.locked_provider_data
            ? "Locked snapshot · status refresh keeps replay data unchanged."
            : "Refresh status checks stored data. It does not update the sources."
        }
        title="Provider status"
      >
        <MetricStrip
          className="providers-context-strip"
          metrics={
            providerHealthLabel(providerStatus) ===
            providerFreshnessLabel(providerStatus)
              ? metrics.slice(1)
              : metrics
          }
          minCardWidth="13rem"
        />
      </VpwCommandPanel>
    </VpwSection>
  )
}

type ProviderStatusSummary = {
  body: string
  consumedWarning: string | null
  title: string
  tone: "info" | "warning"
}

/** One banner for the overall state; it absorbs the backend warning that says the same. */
function providerStatusSummary(
  providerStatus: ProviderStatusPublic | null,
): ProviderStatusSummary | null {
  if (providerStatus === null || providerStatus.last_error) {
    return null
  }
  const warnings = providerStatus.warnings ?? []
  switch (providerDataState(providerStatus)) {
    case "stale": {
      const warning =
        warnings.find((item) =>
          item.startsWith("Provider data is older than"),
        ) ?? null
      return {
        body: providerStatus.snapshot.locked_provider_data
          ? `${warning?.split(". ")[0] ?? "The provider data is stale"}. This replay uses a locked snapshot. Check source timestamps before relying on the recorded priorities.`
          : `${warning ?? "Provider data is older than the freshness threshold."} Review the affected sources before updating data.`,
        consumedWarning: warning,
        title: "Provider data is stale",
        tone: "warning",
      }
    }
    case "not_loaded": {
      const warning =
        warnings.find((item) =>
          item.startsWith("No provider data has been fetched yet"),
        ) ?? null
      return {
        body:
          warning ??
          "No provider data has been fetched yet. The first import fetches NVD, EPSS, and KEV.",
        consumedWarning: warning,
        title: "No provider data yet",
        tone: "info",
      }
    }
    case "degraded":
      return {
        body: "Some provider data is missing or failed to load. Prioritization can continue, but evidence freshness should be reviewed.",
        consumedWarning: null,
        title: "Provider status degraded",
        tone: "warning",
      }
    default:
      return null
  }
}

export function ProviderStatusAlerts({
  providerStatus,
  providerStatusError,
  providerStatusLoading,
}: ProviderStatusAlertsProps) {
  const summary = providerStatusError
    ? null
    : providerStatusSummary(providerStatus)
  const providerWarnings = [...new Set(providerStatus?.warnings ?? [])].filter(
    (warning) => warning !== summary?.consumedWarning,
  )

  return (
    <>
      {providerStatusError ? (
        <VpwStatusBanner title="Provider data unavailable" tone="critical">
          {providerStatusError}
        </VpwStatusBanner>
      ) : null}

      {!providerStatusError && providerStatus?.last_error ? (
        <VpwStatusBanner title="Provider update failed" tone="critical">
          {providerStatus.last_error}
        </VpwStatusBanner>
      ) : null}

      {summary ? (
        <VpwStatusBanner title={summary.title} tone={summary.tone}>
          {summary.body}
        </VpwStatusBanner>
      ) : null}

      {providerWarnings.map((warning) => (
        <VpwStatusBanner key={warning} title="Provider warning" tone="warning">
          {warning}
        </VpwStatusBanner>
      ))}

      {providerStatusLoading ? (
        <VpwPanel className="p-5">
          <VpwSkeletonStack rows={5} />
        </VpwPanel>
      ) : null}
    </>
  )
}
