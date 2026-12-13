import type { AnalysisRunPublic } from "@/client"
import { VpwPanel, VpwSectionHeader } from "@/components/vpw"
import { ImportRunCompareSection } from "./ImportRunCompareSection"
import type { ImportRunSummary } from "./ImportRunDetailTabShared"
import { sbomAssessmentOutcome } from "./sbom-assessment-model"

export function FindingsTab({
  projectRuns = [],
  summary,
}: {
  projectRuns?: readonly AnalysisRunPublic[]
  summary: ImportRunSummary
}) {
  const findingsCount =
    summary.finding_count ??
    (summary.created_findings ?? 0) + (summary.updated_findings ?? 0)
  const compareSection = (
    <ImportRunCompareSection
      projectId={summary.project_id}
      projectRuns={projectRuns}
      targetRunId={summary.id}
    />
  )
  if (findingsCount <= 0) {
    const assessment = summary.evidence?.sbom_assessment
    const outcome = assessment ? sbomAssessmentOutcome(assessment) : null
    return (
      <div className="flex flex-col gap-4">
        <VpwPanel className="flex flex-col gap-4">
          <VpwSectionHeader
            description={
              outcome?.description ??
              "Parser diagnostics may explain why this import did not create or update findings."
            }
            title={outcome?.title ?? "No findings created"}
          />
        </VpwPanel>
        {compareSection}
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-4">
      <VpwSectionHeader
        title={`${findingsCount} ${findingsCount === 1 ? "finding" : "findings"} in this run`}
      />
      {compareSection}
    </div>
  )
}
