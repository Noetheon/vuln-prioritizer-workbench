import { VpwSummaryItem } from "@/components/vpw/VpwSummaryItem"
import type { AssetSummary } from "./asset-model"

export function AssetSummaryCards({
  assetSummary: summary,
  unassigned,
  exposure,
  setExposure,
}: {
  assetSummary: AssetSummary
  unassigned: number
  exposure: string
  setExposure: (value: string) => void
}) {
  const external = exposure === "internet-facing"
  return (
    <>
      <VpwSummaryItem
        label="Internet-facing"
        value={summary.internetFacing}
        ariaLabel={`${summary.internetFacing} internet-facing`}
        pressed={external}
        disabled={!summary.internetFacing && !external}
        onClick={() => setExposure(external ? "all" : "internet-facing")}
        tone={summary.internetFacing ? "warning" : undefined}
      />
      <VpwSummaryItem
        label="High or critical"
        value={summary.highOrCritical}
        tone={summary.highOrCritical ? "warning" : undefined}
      />
      <VpwSummaryItem
        label="Linked findings"
        value={summary.linkedFindings ?? "Unavailable"}
      />
      {unassigned > 0 && (
        <VpwSummaryItem
          label="Without owner"
          value={unassigned}
          tone="warning"
        />
      )}
      {summary.rescoreNeeded > 0 && (
        <VpwSummaryItem
          label="Pending recalculation"
          value={summary.rescoreNeeded}
          tone="warning"
        />
      )}
    </>
  )
}
