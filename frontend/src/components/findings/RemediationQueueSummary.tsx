import { Link } from "@/lib/router"
import { FileDown, Upload } from "lucide-react"
import type { ProjectPublic } from "@/api-client"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import { VpwCommandPanel, VpwToolbarGroup, VpwSection } from "@/components/vpw"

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
          <div className="findings-triage-overview__actions">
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
          </div>
        }
        className="findings-triage-overview"
        title={
          available
            ? `${totalCount} ${scope === "filtered" ? "matching" : "open"} ${totalCount === 1 ? "finding" : "findings"}`
            : scope === "filtered"
              ? "Filtered results"
              : "Open work"
        }
      >
        <VpwToolbarGroup>
          {shortcuts.map(({ label, count, apply }) => (
            <Button
              key={label}
              data-priority={label.toLowerCase()}
              className="triage-shortcut"
              type="button"
              size="sm"
              variant="outline"
              disabled={!available || count === 0}
              onClick={apply}
            >
              <span className="sr-only">Filter by </span>
              {label}{" "}
              <strong className="tabular-nums">
                {available ? (
                  count
                ) : (
                  <>
                    <span aria-hidden="true">—</span>
                    <span className="sr-only">unavailable</span>
                  </>
                )}
              </strong>
            </Button>
          ))}
        </VpwToolbarGroup>
      </VpwCommandPanel>
    </VpwSection>
  )
}
