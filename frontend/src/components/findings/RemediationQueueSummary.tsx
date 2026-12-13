import { VpwSummaryItem } from "@/components/vpw/VpwSummaryItem"
import { Link } from "@/lib/router"
import { FileDown, Upload } from "lucide-react"
import type { ProjectPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import { VpwCommandPanel, VpwSection } from "@/components/vpw"

import type { RemediationQueueProps } from "./RemediationQueue"

type RemediationQueueSummaryProps = {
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
      count: criticalCount,
      apply: () => onFilterChange("priority", "critical"),
    },
    {
      label: "High",
      count: highCount,
      apply: () => onFilterChange("priority", "high"),
    },
    {
      label: "KEV",
      count: kevCount,
      apply: () => onFilterChange("kev", "true"),
    },
    {
      label: "Overdue",
      count: overdueCount,
      apply: () => onFilterChange("sla", "overdue"),
    },
  ]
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
        variant="register"
        title={
          available
            ? `${totalCount} ${scope === "filtered" ? "matching" : "open"} ${totalCount === 1 ? "finding" : "findings"}`
            : scope === "filtered"
              ? "Filtered results"
              : "Open work"
        }
      >
        {shortcuts.map(({ label, count, apply }) => (
          <VpwSummaryItem
            key={label}
            label={label}
            value={available ? count : "—"}
            ariaLabel={`Filter by ${label} ${available ? count : "unavailable"}`}
            disabled={!available || count === 0}
            onClick={apply}
            tone={
              !available || !count
                ? undefined
                : label === "Critical"
                  ? "critical"
                  : "warning"
            }
          />
        ))}
      </VpwCommandPanel>
    </VpwSection>
  )
}
