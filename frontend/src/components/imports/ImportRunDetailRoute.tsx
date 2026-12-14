import {
  Activity,
  CircleCheck,
  FileSearch,
  FileX2,
  ListChecks,
  ListPlus,
  RefreshCw,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  MetricStrip,
  type MetricStripMetric,
  VpwCommandPanel,
  VpwEmptyState,
  VpwPanel,
  VpwSection,
  VpwSkeletonStack,
  VpwStatusBanner,
} from "@/components/vpw"
import { runStatusLabel } from "@/lib/risk-format"
import { Link } from "@/lib/router"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import {
  DiagnosticsTab,
  EvidenceTab,
  FindingsTab,
  MetadataTab,
  OverviewTab,
} from "./ImportRunDetailTabs"
import { ImportSbomAssessment } from "./ImportSbomAssessment"
import {
  formatDateTime,
  formatDisplayType,
  type ImportsWorkbenchProps,
  runFileLabel,
  runTone,
} from "./imports-workbench-model"
import { RunFileName } from "./RunFileName"

type ImportRunDetailRouteProps = ImportsWorkbenchProps & {
  onOpenDiagnostics: (runId: string) => void
}

export function ImportRunDetailRoute({
  onOpenDiagnostics,
  runDetailError,
  runDetailLoading,
  selectedRun,
  selectedRunId,
  selectedRunSummary,
  supportedFormats,
  projectRuns,
  selectedProject,
  onSbomRescan,
  sbomRescanError,
  sbomRescanLoading,
  onSbomEvidenceDownload,
  sbomDownloadLoading,
  sbomDownloadError,
}: ImportRunDetailRouteProps) {
  if (runDetailLoading) {
    return (
      <div className="imports-page-shell w-full min-w-0">
        <VpwPanel>
          <VpwSkeletonStack rows={6} />
        </VpwPanel>
      </div>
    )
  }

  if (runDetailError) {
    return (
      <div className="imports-page-shell w-full min-w-0">
        <VpwStatusBanner title="Run detail unavailable" tone="critical">
          {runDetailError}
        </VpwStatusBanner>
      </div>
    )
  }

  if (!selectedRun || !selectedRunSummary) {
    return (
      <div className="imports-page-shell w-full min-w-0">
        <VpwEmptyState title="Import run not found" />
      </div>
    )
  }

  const projectSearch = selectedProjectRouteSearch(
    selectedRunSummary.project_id,
  )
  const sourceDetails = {
    inputTypeLabel: formatDisplayType(
      selectedRunSummary.input_type,
      supportedFormats,
    ),
    run: selectedRun,
    summary: selectedRunSummary,
  }
  const reviewFindingsPrimary =
    (selectedRunSummary.finding_count ?? 0) > 0 ||
    (selectedRunSummary.created_findings ?? 0) > 0 ||
    (selectedRunSummary.updated_findings ?? 0) > 0
  const metrics: MetricStripMetric[] = [
    {
      icon: <Activity aria-hidden="true" />,
      label: "Status",
      tone: runTone(selectedRunSummary.status),
      value: runStatusLabel(selectedRunSummary.status),
    },
    {
      icon: <ListPlus aria-hidden="true" />,
      label: "Created findings",
      tone: (selectedRunSummary.created_findings ?? 0) > 0 ? "success" : "info",
      value: selectedRunSummary.created_findings ?? 0,
    },
    {
      icon: <RefreshCw aria-hidden="true" />,
      label: "Updated findings",
      tone: (selectedRunSummary.updated_findings ?? 0) > 0 ? "info" : "support",
      value: selectedRunSummary.updated_findings ?? 0,
    },
    {
      description:
        (selectedRunSummary.reopened_findings ?? 0) > 0
          ? `${selectedRunSummary.reopened_findings} reopened`
          : undefined,
      icon: <CircleCheck aria-hidden="true" />,
      label: "Resolved findings",
      tone:
        (selectedRunSummary.resolved_findings ?? 0) > 0 ? "success" : "support",
      value: selectedRunSummary.resolved_findings ?? 0,
    },
    {
      icon: <FileX2 aria-hidden="true" />,
      label: "Ignored lines",
      tone: (selectedRunSummary.ignored_lines ?? 0) > 0 ? "warning" : "success",
      value: selectedRunSummary.ignored_lines ?? 0,
    },
  ]

  return (
    <div className="imports-page-shell vpw-page-stack w-full min-w-0">
      <VpwSection>
        <VpwCommandPanel
          variant="summary"
          actions={
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                onClick={() => onOpenDiagnostics(selectedRunId)}
                type="button"
                variant={reviewFindingsPrimary ? "outline" : "default"}
              >
                <FileSearch aria-hidden="true" data-icon="inline-start" />
                Diagnostics
              </Button>
              <Button
                asChild
                variant={reviewFindingsPrimary ? "default" : "outline"}
              >
                <Link search={projectSearch} to="/triage">
                  <ListChecks aria-hidden="true" data-icon="inline-start" />
                  Open Triage
                </Link>
              </Button>
            </div>
          }
          title={
            <>
              <RunFileName name={runFileLabel(selectedRunSummary)} />{" "}
              <span className="inline-block max-w-full">
                · {formatDateTime(selectedRunSummary.started_at)}
              </span>
            </>
          }
        >
          <MetricStrip metrics={metrics} minCardWidth="10rem" />
        </VpwCommandPanel>
      </VpwSection>

      <ImportSbomAssessment
        assessment={selectedRunSummary.evidence?.sbom_assessment}
        key={selectedRunId}
        onRescan={onSbomRescan}
        rescanError={sbomRescanError}
        rescanLoading={sbomRescanLoading}
        onDownload={onSbomEvidenceDownload}
        downloadLoading={sbomDownloadLoading}
        downloadError={sbomDownloadError}
      />

      <Tabs defaultValue="overview">
        <TabsList aria-label="Import run detail tabs">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="findings">Review findings</TabsTrigger>
          <TabsTrigger value="diagnostics">Diagnostics</TabsTrigger>
          <TabsTrigger value="evidence">Evidence</TabsTrigger>
          <TabsTrigger value="metadata">Metadata</TabsTrigger>
        </TabsList>
        <TabsContent value="overview">
          <OverviewTab {...sourceDetails} projectName={selectedProject?.name} />
        </TabsContent>
        <TabsContent value="findings">
          <FindingsTab projectRuns={projectRuns} summary={selectedRunSummary} />
        </TabsContent>
        <TabsContent value="diagnostics">
          <DiagnosticsTab {...sourceDetails} />
        </TabsContent>
        <TabsContent value="evidence">
          <EvidenceTab {...sourceDetails} />
        </TabsContent>
        <TabsContent value="metadata">
          <MetadataTab run={selectedRun} summary={selectedRunSummary} />
        </TabsContent>
      </Tabs>
    </div>
  )
}
