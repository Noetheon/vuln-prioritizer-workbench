import { FindingQuickViewButton } from "./FindingQuickViewButton"
import { type FindingsTableSelection, SelectFinding } from "./FindingsSelection"
import { FindingsCardControls } from "./FindingsCardControls"
import type { FindingsDirection, QueueSort } from "./remediation-queue-model"
import { FindingCveLink } from "./FindingCveLink"
import { Link } from "@/lib/router"
import { ExternalLink } from "lucide-react"

import type { FindingPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import {
  MetaTag,
  RiskBadge,
  RiskScoreBadge,
  SignalChip,
  StatusLozenge,
  VpwSignalCluster,
} from "@/components/vpw"
import { formatDate } from "@/lib/date-format"
import { isActionableFinding } from "@/lib/finding-queue-labels"
import { formatLabel as labelize } from "@/lib/ui-copy"
import {
  assetLabel,
  componentLabel,
  findingActionLabel,
  findingSlaLabel,
  ownerLabel,
  serviceLabel,
} from "./FindingsDataTableModel"
import type { FindingsUrlSearch } from "./findings-search-state"
import { SlaDueBadge } from "./SlaDueBadge"

type FindingsMobileCardsProps = {
  selection?: FindingsTableSelection
  direction: FindingsDirection
  sort: QueueSort
  onSort: (sort: QueueSort) => void
  findings: readonly FindingPublic[]
  findingSearch: FindingsUrlSearch
  onOpenSheet: (finding: FindingPublic) => void
}

export function FindingsMobileCards({
  selection,
  direction,
  sort,
  onSort,
  findings,
  findingSearch,
  onOpenSheet,
}: FindingsMobileCardsProps) {
  return (
    <section
      aria-label="Findings remediation cards"
      className="findings-mobile-cards"
      data-testid="findings-mobile-cards"
    >
      <FindingsCardControls
        selection={selection}
        direction={direction}
        sort={sort}
        onSort={onSort}
      />
      <div className="findings-mobile-grid">
        {findings.map((finding) => {
          const actionLabel = findingActionLabel(finding)
          const open = isActionableFinding(finding)
          return (
            <article
              aria-label={`Finding ${actionLabel}`}
              className="findings-mobile-card"
              data-testid="findings-mobile-card"
              key={finding.id}
            >
              <div className="findings-mobile-card-header">
                <div className="findings-mobile-card-title">
                  {selection ? (
                    <SelectFinding selection={selection} finding={finding} />
                  ) : null}
                  {open ? (
                    <RiskBadge density="compact" level={finding.priority} />
                  ) : (
                    <span className="finding-priority-closed">
                      {labelize(finding.priority ?? "unknown")}
                    </span>
                  )}
                  <FindingCveLink
                    mobile
                    finding={finding}
                    search={findingSearch}
                  />
                </div>
                {open ? (
                  <RiskScoreBadge
                    density="compact"
                    value={finding.risk_score}
                  />
                ) : null}
              </div>

              <div className="findings-mobile-component">
                <strong
                  className="findings-mobile-component-name"
                  title={componentLabel(finding)}
                >
                  {componentLabel(finding)}
                </strong>
                <span
                  className="findings-mobile-component-detail"
                  title={`${serviceLabel(finding)} / ${assetLabel(finding)}`}
                >
                  {serviceLabel(finding)} / {assetLabel(finding)}
                </span>
                <div className="finding-meta-tags">
                  {finding.asset_environment ? (
                    <MetaTag label={labelize(finding.asset_environment)} />
                  ) : null}
                  {finding.exposure ? (
                    <MetaTag label={labelize(finding.exposure)} />
                  ) : null}
                </div>
              </div>

              <div className="findings-mobile-meta-grid">
                <div>
                  <span className="findings-mobile-label">Owner</span>
                  <strong className="findings-mobile-meta-value">
                    {ownerLabel(finding)}
                  </strong>
                </div>
                <div>
                  <span className="findings-mobile-label">Status</span>
                  <StatusLozenge density="compact" status={finding.status} />
                  <small className="findings-mobile-meta-detail">
                    Last seen {formatDate(finding.last_seen_at)}
                  </small>
                  <div className="finding-meta-tags">
                    {open ? <MetaTag label={findingSlaLabel(finding)} /> : null}
                    <SlaDueBadge finding={finding} overflow="wrap" />
                  </div>
                </div>
              </div>

              <div className="findings-mobile-signals">
                <VpwSignalCluster maxVisible={3}>
                  {finding.in_kev ? <SignalChip kind="kev" /> : null}
                  {finding.epss !== null && finding.epss !== undefined ? (
                    <SignalChip kind="epss" value={finding.epss} />
                  ) : null}
                  {finding.cvss_base_score !== null &&
                  finding.cvss_base_score !== undefined ? (
                    <SignalChip kind="cvss" value={finding.cvss_base_score} />
                  ) : null}
                  {finding.attack_mapped ? <SignalChip kind="attack" /> : null}
                  {finding.suppressed_by_vex ? <SignalChip kind="vex" /> : null}
                </VpwSignalCluster>
              </div>

              <div className="findings-mobile-card-actions">
                <Button
                  asChild
                  className="h-8 px-2"
                  size="sm"
                  variant="outline"
                >
                  <Link
                    aria-label={`Open full detail ${actionLabel}`}
                    params={{ findingId: finding.id }}
                    search={findingSearch}
                    to="/findings/$findingId"
                  >
                    <ExternalLink aria-hidden="true" size={14} />
                    Full detail
                  </Link>
                </Button>
                <FindingQuickViewButton
                  finding={finding}
                  onOpenSheet={onOpenSheet}
                  mobile
                />
              </div>
            </article>
          )
        })}
      </div>
    </section>
  )
}
