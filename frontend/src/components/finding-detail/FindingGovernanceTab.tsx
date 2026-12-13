import type { FindingDetailPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import {
  StatusLozenge,
  VpwKeyValueList,
  VpwSurface,
  VpwSurfaceBody,
  VpwSurfaceHeader,
  VpwSurfaceTitle,
} from "@/components/vpw"
import { Link } from "@/lib/router"
import { formatLabel as labelize, optionalText } from "@/lib/ui-copy"
import type { FindingWaiverEvidence } from "@/lib/waiver-view"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"

import type { FindingOccurrenceRow } from "./finding-detail-model"
import {
  findingOwnerDetailLabel,
  findingSlaLabel,
} from "./finding-detail-model"

export type FindingGovernanceTabProps = {
  finding: FindingDetailPublic
  occurrences: readonly FindingOccurrenceRow[]
  waiverEvidence: FindingWaiverEvidence | null
}

function findingVexLabel(
  finding: FindingDetailPublic,
  occurrences: readonly FindingOccurrenceRow[],
) {
  const occurrenceStatus = occurrences
    .map((occurrence) => String(occurrence.vex_status ?? "").trim())
    .find(Boolean)
  const occurrenceJustification = occurrences
    .map((occurrence) => String(occurrence.vex_justification ?? "").trim())
    .find(Boolean)

  if (finding.suppressed_by_vex) {
    return "Suppressed by VEX"
  }
  if (occurrenceStatus) {
    return labelize(occurrenceStatus)
  }
  if (occurrenceJustification) {
    return labelize(occurrenceJustification)
  }
  return "None recorded"
}

export function FindingGovernanceTab({
  finding,
  occurrences,
  waiverEvidence,
}: FindingGovernanceTabProps) {
  const projectSearch = selectedProjectRouteSearch(finding.project_id)
  const acceptanceState = waiverEvidence
    ? optionalText(waiverEvidence.status)
    : "No accepted risk record exists."

  return (
    <section aria-label="Governance state" className="finding-governance-tab">
      <VpwSurface
        className="finding-tab-card"
        role="region"
        aria-label="Governance summary"
      >
        <VpwSurfaceHeader>
          <div className="finding-card-heading">
            <VpwSurfaceTitle>Ownership and SLA</VpwSurfaceTitle>
            <StatusLozenge status={finding.status} />
          </div>
        </VpwSurfaceHeader>
        <VpwSurfaceBody className="finding-governance-grid">
          <VpwKeyValueList
            className="finding-decision-definition-list compact"
            columns={2}
            items={[
              {
                label: "SLA",
                value: findingSlaLabel(finding),
              },
              {
                label: "Acceptance",
                value: acceptanceState,
              },
              {
                label: "Owner",
                value: findingOwnerDetailLabel(finding, occurrences),
              },
              {
                label: "Service",
                value: optionalText(finding.business_service),
              },
              {
                label: "Asset",
                value: optionalText(finding.asset_name ?? finding.asset_key),
              },
              {
                label: "Exposure",
                value: labelize(finding.exposure),
              },
              {
                label: "VEX",
                value: findingVexLabel(finding, occurrences),
              },
              {
                label: "Ticket / approval",
                value: optionalText(
                  waiverEvidence?.approvalRef ?? waiverEvidence?.ticketUrl,
                ),
              },
            ]}
          />
        </VpwSurfaceBody>
      </VpwSurface>

      {waiverEvidence ? (
        <VpwSurface className="finding-tab-card" aria-label="Risk acceptance">
          <VpwSurfaceHeader>
            <VpwSurfaceTitle>Recorded acceptance</VpwSurfaceTitle>
          </VpwSurfaceHeader>
          <VpwSurfaceBody>
            <VpwKeyValueList
              className="finding-decision-definition-list compact"
              columns={2}
              items={[
                {
                  label: "Owner",
                  value: optionalText(waiverEvidence.owner),
                },
                {
                  label: "Reason",
                  value: optionalText(waiverEvidence.reason),
                },
                {
                  label: "Expires",
                  value: optionalText(waiverEvidence.expiresOn),
                },
                {
                  label: "Review",
                  value: optionalText(waiverEvidence.reviewOn),
                },
                {
                  label: "Scope",
                  value: optionalText(
                    waiverEvidence.matchedScope ?? waiverEvidence.scope,
                  ),
                },
                {
                  label: "Approval",
                  value: optionalText(waiverEvidence.approvalRef),
                },
              ]}
            />
          </VpwSurfaceBody>
        </VpwSurface>
      ) : null}

      <div className="finding-governance-actions">
        <Button asChild size="sm" variant="outline">
          <Link search={projectSearch} to="/risk-acceptance">
            Risk acceptance
          </Link>
        </Button>
      </div>
    </section>
  )
}
