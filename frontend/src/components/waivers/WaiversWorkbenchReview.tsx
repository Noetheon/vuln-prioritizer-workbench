import {
  CountBadge,
  VpwBadge,
  type VpwBadgeTone,
  VpwDataTable,
  type VpwDataTableColumn,
  VpwEmptyState,
  VpwTableCard,
  VpwSection,
} from "@/components/vpw"
import {
  ownerRollups,
  type WaiverOwnerRollup,
  type WaiversWorkbenchProps,
} from "./waivers-workbench-model"

type ReviewQueueItem = {
  id: string
  owner: string
  reason: string
  dateLabel: string
  reviewDate: string
  scope: string
  status: string
  statusTone: VpwBadgeTone
}

const ownerColumns: readonly VpwDataTableColumn<WaiverOwnerRollup>[] = [
  {
    cell: (row) => (
      <div className="vpw-table-cell-stack">
        <strong
          className="vpw-table-cell-primary whitespace-normal [overflow-wrap:anywhere]"
          title={row.owner}
        >
          {row.owner}
        </strong>
      </div>
    ),
    header: "Owner",
    id: "owner",
    width: "34%",
  },
  {
    cell: (row) => <CountBadge value={row.active} />,
    header: "Active",
    id: "active",
    width: "20%",
  },
  {
    cell: (row) => (
      <CountBadge
        tone={row.reviewDue > 0 ? "warning" : "neutral"}
        value={row.reviewDue}
      />
    ),
    header: "Review due",
    id: "review-due",
    width: "22%",
  },
  {
    cell: (row) => <CountBadge value={row.acceptedFindings} />,
    header: "Accepted findings",
    id: "accepted-findings",
    width: "24%",
  },
]

const reviewColumns: readonly VpwDataTableColumn<ReviewQueueItem>[] = [
  {
    id: "scope",
    header: "Scope",
    width: "38%",
    cell: (row) => (
      <div className="vpw-table-cell-stack">
        <strong>{row.scope}</strong>
        <span className="vpw-table-cell-secondary">{row.reason}</span>
      </div>
    ),
  },
  {
    id: "owner",
    header: "Owner",
    width: "24%",
    cell: (row) => <strong>{row.owner}</strong>,
  },
  {
    id: "state",
    header: "State",
    width: "16%",
    cell: (row) => (
      <VpwBadge density="compact" tone={row.statusTone}>
        {row.status}
      </VpwBadge>
    ),
  },
  {
    id: "due",
    header: "Deadline",
    width: "22%",
    cell: (row) => (
      <div className="vpw-table-cell-stack">
        <strong>{row.reviewDate}</strong>
        <span className="vpw-table-cell-secondary">{row.dateLabel}</span>
      </div>
    ),
  },
]

export function WaiverReviewSection({
  queue,
  waivers,
}: {
  queue: readonly ReviewQueueItem[]
  waivers: WaiversWorkbenchProps["waivers"]
}) {
  const rollups = ownerRollups(waivers)

  return (
    <VpwSection className="waivers-governance" aria-label="Governance overview">
      <div className="waivers-governance-grid">
        <VpwTableCard title="Review queue">
          <VpwDataTable
            ariaLabel="Accepted risk review queue"
            columns={reviewColumns}
            data={queue}
            density="compact"
            getRowKey={(row) => row.id}
            minWidth="560px"
            emptyState={
              <VpwEmptyState
                title="No review queue"
                description="No decisions require follow-up."
              />
            }
          />
        </VpwTableCard>
        <VpwTableCard title="Owner rollup">
          <VpwDataTable
            ariaLabel="Accepted risk owner rollup"
            columns={ownerColumns}
            data={rollups}
            density="compact"
            emptyState={
              <VpwEmptyState
                description="Record accepted risk to build owner accountability."
                title="No owner rollup"
              />
            }
            getRowKey={(row) => row.owner}
            className="waivers-owner-rollup-table"
            minWidth="520px"
          />
        </VpwTableCard>
      </div>
    </VpwSection>
  )
}
