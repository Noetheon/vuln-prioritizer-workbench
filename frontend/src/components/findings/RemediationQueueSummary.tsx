import { MetricStrip } from "@/components/vpw"
import { Link } from "@/lib/router"
import {
  AlertTriangle,
  ClockAlert,
  FileDown,
  ShieldAlert,
  OctagonAlert,
  Upload,
} from "lucide-react"
import type { ProjectPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import { VpwCommandPanel, VpwSection } from "@/components/vpw"

import type { RemediationQueueProps } from "./RemediationQueue"

type RemediationQueueSummaryProps = {
  filters: RemediationQueueProps["findingFilters"]
  onFilterChange: RemediationQueueProps["onFilterChange"]
  totalCount: number
  available: boolean
  criticalCount: number
  displayProject: ProjectPublic | null
  highCount: number
  kevCount: number
  overdueCount: number
  // "open-work": the default view; "filtered": the active filters narrow it.
  scope: "filtered" | "open-work"
}

export function RemediationQueueSummary({
  filters,
  onFilterChange,
  totalCount,
  available,
  criticalCount,
  displayProject,
  highCount,
  kevCount,
  overdueCount,
  scope,
}: RemediationQueueSummaryProps) {
  const projectSearch = selectedProjectRouteSearch(displayProject?.id ?? "")
  const shortcuts = [
    {
      label: "Critical",
      icon: OctagonAlert,
      count: criticalCount,
      key: "priority",
      value: "critical",
    },
    {
      label: "High",
      icon: AlertTriangle,
      count: highCount,
      key: "priority",
      value: "high",
    },
    {
      label: "KEV",
      icon: ShieldAlert,
      count: kevCount,
      key: "kev",
      value: "true",
    },
    {
      label: "Overdue",
      icon: ClockAlert,
      count: overdueCount,
      key: "sla",
      value: "overdue",
    },
  ] as const
  return (
    <VpwSection>
      <VpwCommandPanel
        actions={
          <>
            <Button asChild size="sm" variant="outline">
              <Link search={projectSearch} to="/evidence">
                <FileDown aria-hidden="true" className="mr-1.5" size={14} />
                Generate evidence
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link search={projectSearch} to="/imports">
                <Upload aria-hidden="true" className="mr-1.5" size={14} />
                Import findings
              </Link>
            </Button>
          </>
        }
        variant="summary"
        title={
          available
            ? `${totalCount} ${scope === "filtered" ? "matching" : "open"} ${totalCount === 1 ? "finding" : "findings"}`
            : scope === "filtered"
              ? "Filtered results"
              : "Open work"
        }
      >
        <MetricStrip
          aria-label="Finding filters"
          numeric
          metrics={shortcuts.map(({ label, icon: Icon, count, key, value }) => {
            const pressed = filters[key] === value
            return {
              label,
              icon: <Icon aria-hidden="true" />,
              value: available ? count : "—",
              ariaLabel: `Filter by ${label} ${available ? count : "unavailable"}`,
              filter: {
                pressed,
                disabled: !available,
                onClick: () => onFilterChange(key, pressed ? "" : value),
              },
              tone:
                !available || !count
                  ? "neutral"
                  : label === "Critical"
                    ? "critical"
                    : "warning",
            }
          })}
        />
      </VpwCommandPanel>
    </VpwSection>
  )
}
