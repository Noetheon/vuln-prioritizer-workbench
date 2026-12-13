import { Button } from "../ui/button"
import { Globe, ShieldAlert } from "lucide-react"
import type { AssetSummary } from "./asset-model"

export function AssetSummaryCards({
  assetSummary: summary,
  unassigned,
  exposure,
  setExposure,
  total,
  loading,
}: {
  assetSummary: AssetSummary
  unassigned: number
  exposure: string
  setExposure: (value: string) => void
  total: number
  loading: boolean
}) {
  if (loading) return <span role="status">Loading assets…</span>
  return (
    <div role="status" className="asset-metrics">
      <strong>
        {summary.total} of {total} {total === 1 ? "asset" : "assets"}
      </strong>
      <Button
        variant="ghost"
        size="sm"
        type="button"
        aria-pressed={exposure === "internet-facing"}
        disabled={
          summary.internetFacing === 0 && exposure !== "internet-facing"
        }
        onClick={() =>
          setExposure(
            exposure === "internet-facing" ? "all" : "internet-facing",
          )
        }
      >
        <Globe aria-hidden="true" size={15} />
        {summary.internetFacing} internet-facing
      </Button>
      <span data-alert={summary.highOrCritical > 0}>
        <ShieldAlert aria-hidden="true" size={15} />
        {summary.highOrCritical} high or critical{" "}
        {summary.highOrCritical === 1 ? "asset" : "assets"}
      </span>
      {unassigned > 0 && (
        <span data-alert="true">{unassigned} without owner</span>
      )}
      {summary.linkedFindings == null ? (
        <span>Linked count unavailable</span>
      ) : (
        <span>
          {summary.linkedFindings} linked{" "}
          {summary.linkedFindings === 1 ? "finding" : "findings"}
        </span>
      )}
      {summary.rescoreNeeded > 0 && (
        <strong>{summary.rescoreNeeded} pending recalculation</strong>
      )}
    </div>
  )
}
