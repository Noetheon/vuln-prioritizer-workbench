import type { AssetSummary } from "./asset-model"

export function AssetSummaryCards({
  assetSummary: summary,
  total,
  loading,
}: {
  assetSummary: AssetSummary
  total: number
  loading: boolean
}) {
  if (loading) return <span role="status">Loading assets…</span>
  return (
    <div
      role="status"
      className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm tabular-nums"
    >
      <strong>
        {summary.total} of {total} {total === 1 ? "asset" : "assets"}
      </strong>
      <span>{summary.internetFacing} internet-facing</span>
      <span>{summary.highOrCritical} high or critical</span>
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
