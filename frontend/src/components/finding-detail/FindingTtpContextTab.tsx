import {
  VpwBadge,
  type VpwBadgeTone,
  VpwStatusBanner,
  VpwSurface,
  VpwSurfaceBody,
  VpwSurfaceHeader,
  VpwSurfaceTitle,
} from "@/components/vpw"

import type { FindingAttackContext } from "./finding-detail-model"
import {
  attackContextEmptyState,
  attackCoverageStatusLabel,
  attackSourceLabel,
  attackTacticsLabel,
  attackTechniqueRows,
  defensiveActionItems,
} from "./finding-detail-model"
import {
  FindingTtpContextSummary,
  FindingTtpDecisionRows,
  FindingTtpDecisionFlow,
} from "./FindingTtpContextSections"
import { FindingTtpTechnicalEvidence } from "./FindingTtpTechnicalEvidence"

function mappingTone(
  context: FindingAttackContext | null,
  source: string | null | undefined,
): VpwBadgeTone {
  if (source?.toLowerCase().includes("demo")) {
    return "support"
  }
  return context?.mapped ? "success" : "neutral"
}

export type FindingTtpContextTabProps = {
  attackContext: FindingAttackContext | null
}

export function FindingTtpContextTab({
  attackContext,
}: FindingTtpContextTabProps) {
  const attackTechniques = attackTechniqueRows(attackContext)
  const primaryTechnique = attackTechniques[0] ?? null
  const actionItems = defensiveActionItems(primaryTechnique?.defensive_note)
  const coverageStatus = attackCoverageStatusLabel(attackContext)
  const tacticLabel = attackTacticsLabel(
    primaryTechnique?.tactics ?? attackContext?.tactics,
  )
  const techniqueId = primaryTechnique?.technique_id ?? "Technique"
  const techniqueName = primaryTechnique?.name ?? "Technique"
  const techniqueLabel = `${techniqueId} ${techniqueName}`
  const attackSource = attackSourceLabel(
    primaryTechnique?.source ?? attackContext?.source,
    attackContext,
  )
  const attackRationale =
    primaryTechnique?.rationale ?? attackContext?.rationale
  const attackEmpty = attackContextEmptyState(attackContext)

  return (
    <VpwSurface
      aria-label="TTP Context"
      className="finding-tab-card finding-ttp-card"
    >
      <VpwSurfaceHeader className="finding-ttp-card-header">
        <div className="finding-card-heading">
          <VpwSurfaceTitle>Defensive ATT&amp;CK context</VpwSurfaceTitle>
          {!attackEmpty && (
            <VpwBadge tone={mappingTone(attackContext, attackSource)}>
              {attackSource?.toLowerCase().includes("demo")
                ? "Curated demo mapping"
                : "Mapped context"}
            </VpwBadge>
          )}
        </div>
      </VpwSurfaceHeader>
      <VpwSurfaceBody className="finding-ttp-card-content">
        {attackEmpty ? (
          <VpwStatusBanner
            title={
              attackContext?.mapped
                ? "The mapping has no recorded technique details."
                : "No approved ATT&CK mapping is stored for this finding."
            }
            tone="info"
          >
            <p>
              Workbench does not infer tactics or techniques for unmapped CVEs.
              Add a reviewed CTID or local mapping to include this context.
            </p>
            {attackContext?.defensive_note?.trim() && (
              <p className="mt-1 [overflow-wrap:anywhere]">
                {attackContext.defensive_note}
              </p>
            )}
          </VpwStatusBanner>
        ) : (
          <>
            <VpwStatusBanner inline title="Mapping limitations" tone="info">
              A mapping does not prove exploitation or compromise and does not
              override base priority.
            </VpwStatusBanner>
            <FindingTtpContextSummary
              attackContext={attackContext}
              attackSource={attackSource}
              coverageStatus={coverageStatus}
              tacticLabel={tacticLabel}
              techniqueLabel={techniqueLabel}
            />

            <FindingTtpDecisionFlow
              coverageStatus={coverageStatus}
              techniqueId={techniqueId}
            />

            <FindingTtpDecisionRows actionItems={actionItems} />

            <FindingTtpTechnicalEvidence
              attackContext={attackContext}
              attackRationale={attackRationale}
              attackTechniques={attackTechniques}
            />
          </>
        )}
        <details className="border-t border-[var(--vpw-border-subtle)] pt-3 text-sm text-[var(--vpw-text-secondary)]">
          <summary className="cursor-pointer font-medium text-[var(--vpw-text-primary)]">
            Defensive context and limitations
          </summary>
          <p className="mt-2 max-w-prose">
            Use reviewed mappings for remediation planning and coverage review
            only. No exploit steps, payloads, PoC guidance, active probing,
            offensive procedure instructions, or automatic ATT&amp;CK inference.
          </p>
        </details>
      </VpwSurfaceBody>
    </VpwSurface>
  )
}
