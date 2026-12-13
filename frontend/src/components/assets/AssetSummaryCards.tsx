import { Globe2, Link2, RefreshCw, ShieldAlert, UserRoundX } from "lucide-react"
import { MetricStrip, type MetricStripMetric } from "@/components/vpw"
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
  const metrics: MetricStripMetric[] = [
    {
      icon: <Globe2 aria-hidden="true" />,
      label: "Internet-facing",
      value: summary.internetFacing,
      tone: summary.internetFacing ? "warning" : "neutral",
      ariaLabel: `${summary.internetFacing} internet-facing`,
      filter: {
        pressed: external,
        onClick: () => setExposure(external ? "all" : "internet-facing"),
      },
    },
    {
      icon: <ShieldAlert aria-hidden="true" />,
      label: "High or critical",
      value: summary.highOrCritical,
      tone: summary.highOrCritical ? "warning" : "neutral",
    },
    {
      icon: <Link2 aria-hidden="true" />,
      label: "Linked findings",
      value: summary.linkedFindings ?? "Unavailable",
      tone: "info",
    },
  ]
  if (unassigned > 0)
    metrics.push({
      icon: <UserRoundX aria-hidden="true" />,
      label: "Without owner",
      value: unassigned,
      tone: "warning",
    })
  if (summary.rescoreNeeded > 0)
    metrics.push({
      icon: <RefreshCw aria-hidden="true" />,
      label: "Pending recalculation",
      value: summary.rescoreNeeded,
      tone: "warning",
    })
  return <MetricStrip aria-label="Asset summary" numeric metrics={metrics} />
}
