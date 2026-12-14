import { useId } from "react"
import type { FindingPublic } from "@/api-client"
import { Checkbox } from "@/components/ui/checkbox"
import type { SelectAllState } from "@/lib/finding-bulk-selection"
import { findingActionLabel } from "./FindingsDataTableModel"

export type FindingsTableSelection = {
  allState: SelectAllState
  isSelected: (findingId: string) => boolean
  onToggle: (findingId: string, checked: boolean) => void
  onToggleAll: (checked: boolean) => void
}

type SelectionProps = { selection: FindingsTableSelection }

export function SelectFindingsPage({
  selection,
  withLabel,
}: SelectionProps & { withLabel?: boolean }) {
  const id = useId()
  const control = (
    <Checkbox
      id={id}
      aria-label="Select all findings on this page"
      checked={selection.allState}
      onCheckedChange={(checked) => selection.onToggleAll(checked === true)}
    />
  )
  if (!withLabel) return control
  return (
    <label
      htmlFor={id}
      className="flex min-h-9 cursor-pointer items-center gap-2 text-sm"
    >
      {control}
      <span>
        All<span className="max-[23rem]:hidden"> on page</span>
      </span>
    </label>
  )
}

export function SelectFinding({
  selection,
  finding,
}: SelectionProps & { finding: FindingPublic }) {
  return (
    <Checkbox
      aria-label={`Select ${findingActionLabel(finding)}`}
      checked={selection.isSelected(finding.id)}
      onCheckedChange={(checked) =>
        selection.onToggle(finding.id, checked === true)
      }
    />
  )
}
