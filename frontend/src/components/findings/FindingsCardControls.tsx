import { ArrowDown, ArrowUp } from "lucide-react"
import {
  type FindingsTableSelection,
  SelectFindingsPage,
} from "./FindingsSelection"
import { Button } from "@/components/ui/button"
import { VpwSelectControl } from "@/components/vpw"
import { sortOptions } from "./findings-search-types"
import type { FindingsDirection, QueueSort } from "./remediation-queue-model"

const orderLabels: Record<QueueSort, string> = {
  operational: "Default",
  priority: "Priority",
  score: "Score",
  cve: "Finding",
  component: "Component",
  owner: "Owner",
  status: "Status",
  epss: "EPSS",
  cvss: "CVSS",
  kev: "KEV",
  last_seen: "Last seen",
}
const orders = sortOptions.map((value) => ({
  value,
  label: orderLabels[value],
}))

type CardControlsProps = {
  selection?: FindingsTableSelection
  sort: QueueSort
  direction: FindingsDirection
  onSort: (sort: QueueSort) => void
}

export function FindingsCardControls({
  selection,
  sort,
  direction,
  onSort,
}: CardControlsProps) {
  const ascending = direction === "asc"
  const OrderIcon = ascending ? ArrowUp : ArrowDown
  const label = ascending
    ? "Sorted ascending. Switch to descending"
    : "Sorted descending. Switch to ascending"
  return (
    <div className="findings-card-controls">
      {selection ? (
        <SelectFindingsPage selection={selection} withLabel />
      ) : null}
      <div className="flex min-w-0 items-center gap-1">
        <VpwSelectControl
          ariaLabel="Sort findings by"
          className="h-9 min-w-0 text-sm"
          onValueChange={(next) => {
            const selected = sortOptions.find((key) => key === next)
            if (selected && selected !== sort) onSort(selected)
          }}
          options={orders}
          value={sort}
        />
        <Button
          aria-label={label}
          title={label}
          onClick={() => onSort(sort)}
          size="icon"
          type="button"
          variant="outline"
          className="size-9 shrink-0"
        >
          <OrderIcon aria-hidden="true" />
        </Button>
      </div>
    </div>
  )
}
