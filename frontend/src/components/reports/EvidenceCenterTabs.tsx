import type {
  AnalysisRunPublic,
  AnalysisRunSummaryPublic,
  ProjectDecisionSummaryPublic,
  ProjectPublic,
  ProviderStatusPublic,
  ReportPublic,
  ReportVerificationPublic,
} from "@/api-client"
import {
  VpwEmptyState,
  VpwSection,
  VpwSectionHeader,
  VpwStatusBanner,
} from "@/components/vpw"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import type { ArtifactCard } from "@/lib/report-capability-catalog"
import type { ReportFormat } from "@/lib/report-format"
import {
  ArtifactSection,
  EvidenceLifecycle,
  ExecutiveDecision,
  ManifestPreview,
  QualityFacts,
  ReportHistory,
} from "./EvidenceCenterSections"

type EvidenceCenterTabsProps = {
  activeReportFormat: string
  artifactCards: readonly ArtifactCard[]
  currentStateSelected?: boolean
  hasDecisionContext: boolean
  // Every report of the project; the History tab shows it for the current state.
  historyReports?: ReportPublic[]
  historyReportsLoading?: boolean
  onCreateReport: (format: ReportFormat) => Promise<void>
  onDownloadReport: (report: ReportPublic) => Promise<void>
  onVerifyReport: (report: ReportPublic) => Promise<void>
  projectRuns?: readonly AnalysisRunPublic[]
  projectSummary: ProjectDecisionSummaryPublic | null
  providerStatus: ProviderStatusPublic | null
  reportActionsEnabled: boolean
  reports: ReportPublic[]
  reportsLoading: boolean
  selectedProject: ProjectPublic | null
  selectedReportRun: AnalysisRunPublic | null
  selectedRunSummary: AnalysisRunSummaryPublic | null
  verificationLoading: boolean
  verificationReport: ReportVerificationPublic | null
  verificationReportTarget: ReportPublic | null
}

export function EvidenceCenterTabs({
  activeReportFormat,
  artifactCards,
  currentStateSelected = false,
  hasDecisionContext,
  historyReports = [],
  historyReportsLoading = false,
  onCreateReport,
  onDownloadReport,
  onVerifyReport,
  projectRuns = [],
  projectSummary,
  providerStatus,
  reportActionsEnabled,
  reports,
  reportsLoading,
  selectedProject,
  selectedReportRun,
  selectedRunSummary,
  verificationLoading,
  verificationReport,
  verificationReportTarget,
}: EvidenceCenterTabsProps) {
  const hasArtifacts = reports.length > 0
  const runFailed = selectedReportRun?.status === "failed"

  return (
    <Tabs
      className="evidence-tabs flex flex-col gap-4"
      defaultValue="artifacts"
    >
      <TabsList aria-label="Evidence Center sections">
        <TabsTrigger value="artifacts">Artifacts</TabsTrigger>
        <TabsTrigger value="decision">Decision Summary</TabsTrigger>
        <TabsTrigger value="manifest">Manifest & Verification</TabsTrigger>
        <TabsTrigger value="history">History</TabsTrigger>
        <TabsTrigger value="quality">Data Quality</TabsTrigger>
      </TabsList>

      <TabsContent className="mt-0 flex flex-col gap-4" value="artifacts">
        {!currentStateSelected && !selectedReportRun ? (
          <VpwEmptyState
            description="Select a completed import run to generate evidence."
            title="No import run selected"
          />
        ) : null}
        {runFailed ? (
          <VpwStatusBanner title="Run failed" tone="critical">
            The selected run did not complete. Parser output and run diagnostics
            are available from the Imports route before evidence can be
            generated.
          </VpwStatusBanner>
        ) : null}
        {hasArtifacts || reportsLoading ? (
          <ReportHistory
            emptyDescription="No artifacts generated yet. Generate an executive report, technical report, or evidence bundle for this run."
            mode="inventory"
            onDownload={onDownloadReport}
            onVerify={onVerifyReport}
            panelTitle="Generated artifacts"
            reports={reports}
            reportsLoading={reportsLoading}
            verificationLoading={verificationLoading}
            verificationReport={verificationReport}
            verificationReportTarget={verificationReportTarget}
          />
        ) : null}
        <ArtifactSection
          activeReportFormat={activeReportFormat}
          artifactCards={artifactCards}
          onCreateReport={onCreateReport}
          onDownloadReport={onDownloadReport}
          onVerifyReport={onVerifyReport}
          reportActionsEnabled={reportActionsEnabled}
          reports={reports}
          selectedReportRun={selectedReportRun}
          selectedRunSummary={selectedRunSummary}
        />
      </TabsContent>

      <TabsContent className="mt-0" value="decision">
        <VpwSection>
          <VpwSectionHeader title="Executive Decision" />
          {hasDecisionContext ? (
            <ExecutiveDecision
              onCreateReport={onCreateReport}
              onDownloadReport={onDownloadReport}
              artifactCards={artifactCards}
              projectSummary={projectSummary}
              reports={reports}
              selectedProject={selectedProject}
              selectedReportRun={selectedReportRun}
              selectedRunSummary={selectedRunSummary}
            />
          ) : (
            <VpwEmptyState
              description={
                currentStateSelected
                  ? "Generate a report to see decisions for the current project."
                  : "Select a completed run to see its decisions."
              }
              title="No decision context selected"
            />
          )}
        </VpwSection>
      </TabsContent>

      <TabsContent className="mt-0 flex flex-col gap-4" value="manifest">
        <EvidenceLifecycle
          currentStateSelected={currentStateSelected}
          activeReportFormat={activeReportFormat}
          reportActionsEnabled={reportActionsEnabled}
          reports={reports}
          reportsLoading={reportsLoading}
          selectedReportRun={selectedReportRun}
          verificationLoading={verificationLoading}
          verificationReport={verificationReport}
          verificationReportTarget={verificationReportTarget}
        />
        <ManifestPreview
          onDownload={onDownloadReport}
          onVerify={onVerifyReport}
          providerStatus={providerStatus}
          reports={reports}
          selectedProject={selectedProject}
          selectedReportRun={selectedReportRun}
          verificationLoading={verificationLoading}
          verificationReport={verificationReport}
          verificationReportTarget={verificationReportTarget}
        />
      </TabsContent>

      <TabsContent className="mt-0" value="history">
        <ReportHistory
          emptyDescription={
            currentStateSelected
              ? "Generate a report to record the project's current state."
              : undefined
          }
          mode="history"
          onDownload={onDownloadReport}
          onVerify={onVerifyReport}
          panelTitle={
            currentStateSelected ? "Project artifacts" : "Run artifacts"
          }
          reports={currentStateSelected ? historyReports : reports}
          reportsLoading={
            currentStateSelected ? historyReportsLoading : reportsLoading
          }
          runs={projectRuns}
          verificationLoading={verificationLoading}
          verificationReport={verificationReport}
          verificationReportTarget={verificationReportTarget}
        />
      </TabsContent>

      <TabsContent className="mt-0" value="quality">
        <VpwSection>
          <QualityFacts
            providerStatus={providerStatus}
            reports={reports}
            selectedReportRun={selectedReportRun}
            selectedRunSummary={selectedRunSummary}
            verificationLoading={verificationLoading}
            verificationReport={verificationReport}
            verificationReportTarget={verificationReportTarget}
          />
        </VpwSection>
      </TabsContent>
    </Tabs>
  )
}
