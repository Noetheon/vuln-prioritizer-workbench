import type { FindingPublic } from "@/api-client"
import { VpwDataTable } from "@/components/vpw"
import { buildFindingsDataTableColumns } from "./FindingsDataTableColumns"
import type { FindingsTableSelection } from "./FindingsSelection"
import { FindingsMobileCards } from "./FindingsMobileCards"
import type { FindingsUrlSearch } from "./findings-search-state"
import type { FindingsDirection, QueueSort } from "./remediation-queue-model"

export type { QueueSort } from "./remediation-queue-model"

type FindingsDataTableProps = {
  findings: readonly FindingPublic[]
  findingDirection: FindingsDirection
  findingSearch: FindingsUrlSearch
  onOpenSheet: (finding: FindingPublic) => void
  onSort: (sort: QueueSort) => void
  queueSort: QueueSort
  selection?: FindingsTableSelection
}

export function FindingsDataTable({
  findings,
  findingDirection,
  findingSearch,
  onOpenSheet,
  onSort,
  queueSort,
  selection,
}: FindingsDataTableProps) {
  const columns = buildFindingsDataTableColumns({
    findingDirection,
    findingSearch,
    onOpenSheet,
    onSort,
    queueSort,
    selection,
  })

  return (
    <>
      <FindingsMobileCards
        selection={selection}
        direction={findingDirection}
        sort={queueSort}
        onSort={onSort}
        findingSearch={findingSearch}
        findings={findings}
        onOpenSheet={onOpenSheet}
      />
      <div className="finding-table-scroll-shell">
        <VpwDataTable
          ariaLabel="Findings table scroll region"
          caption="Findings remediation queue"
          columns={columns}
          data={findings}
          density="standard"
          getRowKey={(finding) => finding.id}
          minWidth="892px"
          mobileCards={false}
          tableClassName="table-fixed"
        />
      </div>
    </>
  )
}
