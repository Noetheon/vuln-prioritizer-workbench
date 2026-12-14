import { Database, History, Plus, TableProperties } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  MetricStrip,
  type MetricStripMetric,
  VpwCommandPanel,
  VpwPanel,
  VpwSection,
  VpwSectionHeader,
} from "@/components/vpw"
import { supportedImportCategories } from "@/lib/import-format-metadata"
import {
  formatProviderFreshness,
  providerDataTone,
} from "@/lib/provider-format"
import { runStatusLabel } from "@/lib/risk-format"
import { Link } from "@/lib/router"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import { RecentImports } from "./ImportsWorkbenchHistory"
import {
  formatDateTime,
  type ImportsWorkbenchProps,
  runFileLabel,
  runTone,
} from "./imports-workbench-model"
import { stepLabels } from "./new-import-route-state"
import { RunFileName } from "./RunFileName"

type ImportsHomeRouteProps = ImportsWorkbenchProps & {
  diagnosticsOpen: boolean
  diagnosticsRunId: string
  onDiagnosticsOpenChange: (open: boolean) => void
  onOpenDiagnostics: (runId: string) => void
}

export function ImportsHomeRoute(props: ImportsHomeRouteProps) {
  const providerSummary = formatProviderFreshness(props.providerStatus)
  const lastRun = props.projectRuns[0] ?? null
  const projectSearch = selectedProjectRouteSearch(props.selectedProjectId)
  const formatCategories = supportedImportCategories(props.supportedFormats)
  const capabilitiesUnavailable =
    Boolean(props.capabilitiesError) ||
    (!props.capabilitiesLoading && props.supportedFormats.length === 0)
  const metrics: MetricStripMetric[] = [
    {
      description: providerSummary.detail,
      icon: <Database aria-hidden="true" className="h-4 w-4" />,
      label: "Provider data",
      tone: providerDataTone(props.providerStatus),
      value: providerSummary.value,
    },
    {
      description: lastRun ? (
        <>
          <RunFileName name={runFileLabel(lastRun)} /> ·{" "}
          {formatDateTime(lastRun.started_at)}
        </>
      ) : undefined,
      icon: <History aria-hidden="true" className="h-4 w-4" />,
      label: "Latest run",
      tone: lastRun?.status ? runTone(lastRun.status) : "info",
      value: lastRun ? runStatusLabel(lastRun.status) : "None yet",
    },
  ]

  return (
    <div className="imports-page-shell vpw-page-stack w-full min-w-0">
      <VpwSection>
        <VpwCommandPanel
          variant="summary"
          actions={
            <div className="flex flex-wrap justify-end gap-2">
              <Button asChild variant="outline">
                <Link search={projectSearch} to="/imports/formats">
                  <TableProperties
                    aria-hidden="true"
                    data-icon="inline-start"
                  />
                  Supported formats
                </Link>
              </Button>
              {capabilitiesUnavailable ? (
                <Button disabled>
                  <Plus aria-hidden="true" data-icon="inline-start" />
                  New import
                </Button>
              ) : (
                <Button asChild>
                  <Link search={projectSearch} to="/imports/new">
                    <Plus aria-hidden="true" data-icon="inline-start" />
                    New import
                  </Link>
                </Button>
              )}
            </div>
          }
          title={
            props.projects.length > 1 && props.selectedProject
              ? props.selectedProject.name
              : "Import status"
          }
        >
          <MetricStrip metrics={metrics} minCardWidth="13rem" />
        </VpwCommandPanel>
      </VpwSection>

      <RecentImports {...props} onOpenDiagnostics={props.onOpenDiagnostics} />

      {!lastRun &&
      !props.runsLoading &&
      !props.runsError &&
      !capabilitiesUnavailable &&
      formatCategories.length ? (
        <VpwPanel className="grid gap-5">
          <VpwSectionHeader title="Quick start" />
          <ol className="grid gap-3 text-sm sm:grid-cols-2 xl:grid-cols-4">
            {stepLabels.map(({ id, label }) => (
              <li className="flex items-center gap-2 font-medium" key={id}>
                <span
                  aria-hidden="true"
                  className="grid size-6 shrink-0 place-items-center rounded-full bg-[var(--vpw-bg-panel)] font-semibold"
                >
                  {id}
                </span>
                {label}
                {id === 3 ? " (optional)" : ""}
              </li>
            ))}
          </ol>
          <dl
            aria-label="Supported formats by category"
            className="flex flex-wrap gap-x-6 gap-y-2 border-t border-[var(--vpw-border-default)] pt-4 text-sm"
          >
            {formatCategories.map(({ category, label }) => (
              <div className="flex gap-2" key={category}>
                <dt className="text-[var(--vpw-text-secondary)]">{label}</dt>
                <dd className="font-semibold tabular-nums">
                  {
                    props.supportedFormats.filter(
                      (format) => format.category === category,
                    ).length
                  }
                </dd>
              </div>
            ))}
          </dl>
        </VpwPanel>
      ) : null}
    </div>
  )
}
