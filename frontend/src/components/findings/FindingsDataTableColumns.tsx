import { FindingQuickViewButton } from "./FindingQuickViewButton"
import { FindingCveLink } from "./FindingCveLink"
import { Link } from "@/lib/router"
import { ExternalLink } from "lucide-react"
import type { FindingPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import {
  type FindingsTableSelection,
  SelectFinding,
  SelectFindingsPage,
} from "./FindingsSelection"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import {
  MetaTag,
  RiskBadge,
  RiskScoreBadge,
  SignalChip,
  StatusLozenge,
  VpwSignalCluster,
  type VpwDataTableColumn,
  type VpwDataTableSort,
} from "@/components/vpw"
import { formatDate } from "@/lib/date-format"
import { isActionableFinding } from "@/lib/finding-queue-labels"
import { formatLabel as labelize } from "@/lib/ui-copy"
import {
  assetLabel,
  componentLabel,
  findingActionLabel,
  formatDateTime,
  findingSlaLabel,
  ownerLabel,
  serviceLabel,
  sortAriaState,
} from "./FindingsDataTableModel"
import type { FindingsUrlSearch } from "./findings-search-state"
import { SlaDueBadge } from "./SlaDueBadge"
import type { FindingsDirection, QueueSort } from "./remediation-queue-model"

type BuildFindingsColumnsOptions = {
  findingDirection: FindingsDirection
  findingSearch: FindingsUrlSearch
  onOpenSheet: (finding: FindingPublic) => void
  onSort: (sort: QueueSort) => void
  queueSort: QueueSort
  selection?: FindingsTableSelection
}

function selectionColumn(
  selection: FindingsTableSelection,
): VpwDataTableColumn<FindingPublic> {
  return {
    id: "select",
    header: <SelectFindingsPage selection={selection} />,
    cell: (finding) => (
      <SelectFinding selection={selection} finding={finding} />
    ),
    className: "px-2",
    headerClassName: "px-2",
    width: "2rem",
  }
}

export function buildFindingsDataTableColumns({
  findingDirection,
  findingSearch,
  onOpenSheet,
  onSort,
  queueSort,
  selection,
}: BuildFindingsColumnsOptions): readonly VpwDataTableColumn<FindingPublic>[] {
  const sortable = (sort: QueueSort, label: string): VpwDataTableSort => ({
    active: queueSort === sort,
    direction: queueSort === sort ? findingDirection : undefined,
    label,
    onSort: () => onSort(sort),
  })
  const ariaSort = (sort: QueueSort) =>
    sortAriaState(findingDirection, queueSort, sort)

  return [
    ...(selection ? [selectionColumn(selection)] : []),
    {
      id: "priority",
      header: "Priority",
      sort: sortable("priority", "Priority"),
      ariaSort: ariaSort("priority"),
      cell: (finding) => <FindingPriorityCell finding={finding} />,
      width: "clamp(5.25rem,9cqi,9rem)",
    },
    {
      id: "score",
      header: "Score",
      sort: sortable("score", "Score"),
      ariaSort: ariaSort("score"),
      cell: (finding) =>
        isActionableFinding(finding) ? (
          <RiskScoreBadge density="compact" value={finding.risk_score} />
        ) : (
          "—"
        ),
      width: "clamp(4rem,8cqi - .875rem,7rem)",
    },
    {
      id: "finding",
      header: "Finding",
      sort: sortable("cve", "Finding"),
      ariaSort: ariaSort("cve"),
      cell: (finding) => (
        <div className="finding-primary-cell">
          <FindingCveLink finding={finding} search={findingSearch} />
        </div>
      ),
      className: "min-w-0",
    },
    {
      id: "component",
      header: "Component",
      sort: sortable("component", "Component"),
      ariaSort: ariaSort("component"),
      cell: (finding) => (
        <div
          className="finding-component-name"
          title={finding.component_purl ?? componentLabel(finding)}
        >
          <strong>{finding.component_name || componentLabel(finding)}</strong>
          {finding.component_name && finding.component_version ? (
            <span className="remediation-subtext block">
              {finding.component_version}
            </span>
          ) : null}
        </div>
      ),
      width: "clamp(6.25rem,20cqi - 5.25rem,17cqi)",
    },
    {
      id: "asset",
      header: "Asset / Owner",
      ariaSort: ariaSort("owner"),
      cell: (finding) => (
        <div className="finding-asset-cell">
          <strong className="block truncate" title={assetLabel(finding)}>
            {assetLabel(finding)}
          </strong>
          <span
            className="remediation-subtext truncate"
            title={`Service: ${serviceLabel(finding)}`}
          >
            {serviceLabel(finding)}
          </span>
          <span
            className="remediation-subtext truncate"
            title={`Owner: ${ownerLabel(finding)}`}
          >
            <span className="sr-only">Owner: </span>
            {ownerLabel(finding)}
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
      ),
      className: "min-w-0",
      sort: sortable("owner", "Asset / Owner"),
      width: "clamp(8.625rem,30cqi - 9rem,20cqi)",
    },
    {
      id: "signals",
      header: "Signals",
      ariaSort: ariaSort("epss"),
      cell: (finding) => (
        <VpwSignalCluster maxVisible={3}>
          {finding.in_kev ? <SignalChip kind="kev" /> : null}
          {finding.epss !== null && finding.epss !== undefined ? (
            <SignalChip kind="epss" value={finding.epss} />
          ) : null}
          {finding.cvss_base_score !== null &&
          finding.cvss_base_score !== undefined ? (
            <SignalChip kind="cvss" value={finding.cvss_base_score} />
          ) : null}
          {finding.attack_mapped ? (
            <SignalChip overflow="wrap" kind="attack" />
          ) : null}
          {finding.suppressed_by_vex ? <SignalChip kind="vex" /> : null}
        </VpwSignalCluster>
      ),
      sort: sortable("epss", "Signals"),
      width: "clamp(6.625rem,14cqi - 2.5rem,16rem)",
    },
    {
      id: "status",
      header: "Status / SLA",
      ariaSort: ariaSort("status"),
      cell: (finding) => <FindingStatusCell finding={finding} />,
      sort: sortable("status", "Status / SLA"),
      width: "clamp(8.75rem,15cqi,18rem)",
    },
    {
      id: "view",
      header: "Actions",
      cell: (finding) => {
        const actionLabel = findingActionLabel(finding)
        return (
          <div className="vpw-table-actions">
            <FindingQuickViewButton
              finding={finding}
              onOpenSheet={onOpenSheet}
            />
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  asChild
                  className="vpw-table-action-button finding-view-action"
                  size="icon-sm"
                  type="button"
                  variant="outline"
                >
                  <Link
                    aria-label={`Open full detail ${actionLabel}`}
                    params={{ findingId: finding.id }}
                    search={findingSearch}
                    to="/findings/$findingId"
                  >
                    <ExternalLink aria-hidden="true" size={16} />
                  </Link>
                </Button>
              </TooltipTrigger>
              <TooltipContent side="left">Full detail</TooltipContent>
            </Tooltip>
          </div>
        )
      },
      // Stays in view when a narrow screen scrolls the table sideways.
      className: "finding-actions-column px-2 text-right",
      headerClassName:
        "finding-actions-column finding-actions-header px-2 text-right",
      width: "clamp(5rem,8cqi,6.25rem)",
    },
  ]
}

/** Priority for open work; closed findings are no longer ranked. */
function FindingPriorityCell({ finding }: { finding: FindingPublic }) {
  if (!isActionableFinding(finding)) {
    return (
      <span
        className="finding-priority-closed"
        title="Closed findings are not ranked; the score applies to open work."
      >
        {labelize(finding.priority ?? "unknown")}
      </span>
    )
  }
  return (
    <div className="finding-priority-cell">
      <RiskBadge density="compact" level={finding.priority} />
    </div>
  )
}

/** Status, the SLA of open work, and when the finding was last seen. */
function FindingStatusCell({ finding }: { finding: FindingPublic }) {
  const open = isActionableFinding(finding)
  return (
    <div className="finding-status-cell">
      <div className="finding-meta-tags">
        <StatusLozenge density="compact" status={finding.status} />
        {finding.under_investigation ? <MetaTag label="Under review" /> : null}
        {finding.waived ? <MetaTag label="Accepted risk" /> : null}
      </div>
      <SlaDueBadge finding={finding} overflow="wrap" />
      {open ? (
        <span className="remediation-subtext">
          SLA {findingSlaLabel(finding)}
        </span>
      ) : null}
      <span
        className="remediation-subtext"
        title={`Last seen ${formatDateTime(finding.last_seen_at)}`}
      >
        Last seen {formatDate(finding.last_seen_at)}
      </span>
    </div>
  )
}
