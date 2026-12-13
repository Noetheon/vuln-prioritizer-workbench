import { Clock3, Gauge, ShieldAlert, TrendingUp } from "lucide-react"
import type {
  FindingDetailPublic,
  FindingExplanationPublic,
} from "@/api-client"
import {
  MetricStrip,
  type MetricStripMetric,
  RiskBadge,
  SignalChip,
  StatusLozenge,
  VpwCommandPanel,
} from "@/components/vpw"
import { PriorityPolicyLink } from "@/components/findings/PriorityPolicyLink"
import { slaDueSummary } from "@/lib/finding-sla-due"
import { formatEpss, formatNullableNumber } from "@/lib/risk-format"

import {
  compactFindingText,
  findingComponentDetailLabel,
  findingGovernanceActionNote,
  findingGovernanceStatus,
  findingHeroSummary,
  findingRecommendedAction,
  findingSlaLabel,
} from "./finding-detail-model"

export type FindingDetailContextProps = {
  explanation: FindingExplanationPublic | null
  finding: FindingDetailPublic
}

export function FindingDetailContext({
  explanation,
  finding,
}: FindingDetailContextProps) {
  const recommendedAction = findingRecommendedAction(finding, explanation)
  const governanceStatus = findingGovernanceStatus(finding)
  const governanceNote = findingGovernanceActionNote(finding)
  const due = slaDueSummary(finding)
  const riskMetrics: MetricStripMetric[] = [
    {
      description: governanceStatus ? "Residual signal score" : undefined,
      icon: <Gauge aria-hidden="true" />,
      label: "Risk score",
      tone:
        governanceStatus || finding.risk_score == null
          ? "neutral"
          : finding.priority === "critical"
            ? "critical"
            : finding.priority === "high"
              ? "warning"
              : "info",
      value: formatNullableNumber(finding.risk_score),
    },
    {
      icon: <TrendingUp aria-hidden="true" />,
      label: "EPSS",
      tone: finding.epss == null ? "neutral" : "info",
      value: formatEpss(finding.epss),
    },
    {
      icon: <ShieldAlert aria-hidden="true" />,
      label: "CVSS",
      tone: finding.cvss_base_score == null ? "neutral" : "info",
      value: formatNullableNumber(finding.cvss_base_score),
    },
    {
      description: due?.label,
      icon: <Clock3 aria-hidden="true" />,
      label: "SLA",
      tone: due?.tone ?? "neutral",
      value: (
        <PriorityPolicyLink projectId={finding.project_id}>
          {findingSlaLabel(finding)}
        </PriorityPolicyLink>
      ),
    },
  ]

  return (
    <VpwCommandPanel
      variant="summary"
      actions={
        <div className="finding-decision-badges">
          <RiskBadge level={finding.priority} />
          <StatusLozenge status={finding.status} />
          {finding.in_kev ? <SignalChip kind="kev" /> : null}
        </div>
      }
      aria-label="Finding decision summary"
      className="finding-detail-context"
      description={
        <>
          <span className="block font-semibold text-[var(--vpw-text-primary)]">
            {findingComponentDetailLabel(finding)}
          </span>{" "}
          {compactFindingText(findingHeroSummary(finding, explanation), 220)}
        </>
      }
      note={
        governanceNote ? (
          <>
            <span className="font-semibold text-[var(--vpw-text-primary)]">
              Governance state:{" "}
            </span>
            <span>{governanceNote}</span>
          </>
        ) : (
          <>
            <span className="font-semibold text-[var(--vpw-text-primary)]">
              Recommended action:{" "}
            </span>
            <span>{recommendedAction}</span>
          </>
        )
      }
      role="region"
      title={<span className="font-mono">{finding.cve_id}</span>}
    >
      <MetricStrip
        aria-label="Risk indicators"
        metrics={riskMetrics}
        minCardWidth="10.75rem"
      />
    </VpwCommandPanel>
  )
}
