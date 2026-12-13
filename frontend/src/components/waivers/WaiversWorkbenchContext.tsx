import { VpwSummaryItem } from "@/components/vpw/VpwSummaryItem"
import { Link } from "@/lib/router"
import { ExternalLink, Plus } from "lucide-react"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import { VpwCommandPanel, VpwSection } from "@/components/vpw"
import type { WaiversWorkbenchProps } from "./waivers-workbench-model"

type WaiverMetricValues = Pick<WaiversWorkbenchProps, "waiversLoading"> & {
  evidenceView: string
  setEvidenceView: (value: string) => void
  view: string
  setView: (value: string) => void
  acceptedFindings: string
  activeWaivers: number
  expiringSoon: string
  missingApprovals: number
  reviewDue: string
}

export function WaiversContext({
  evidenceView,
  setEvidenceView,
  view,
  setView,
  acceptedFindings,
  activeWaivers,
  expiringSoon,
  missingApprovals,
  openWaiverDrawer,
  projectListLoading,
  projects,
  reviewDue,
  selectedProjectId,
  waiversLoading,
}: Pick<
  WaiversWorkbenchProps,
  "openWaiverDrawer" | "projectListLoading" | "projects" | "selectedProjectId"
> &
  WaiverMetricValues) {
  const projectSearch = selectedProjectRouteSearch(selectedProjectId)

  return (
    <VpwSection>
      <VpwCommandPanel
        variant="register"
        actions={
          <>
            <Button
              disabled={projectListLoading || projects.length === 0}
              onClick={() => openWaiverDrawer("create")}
              type="button"
            >
              <Plus aria-hidden="true" data-icon="inline-start" />
              Record accepted risk
            </Button>
            <Button asChild variant="outline">
              <Link
                search={{ ...projectSearch, status: "accepted" }}
                to="/triage"
              >
                <ExternalLink aria-hidden="true" data-icon="inline-start" />
                View accepted
              </Link>
            </Button>
          </>
        }
        title={
          waiversLoading
            ? "Loading decisions…"
            : `${activeWaivers} active ${activeWaivers === 1 ? "decision" : "decisions"}`
        }
      >
        {missingApprovals > 0 && !waiversLoading && (
          <VpwSummaryItem
            label="Missing reference"
            value={missingApprovals}
            tone="warning"
            ariaLabel={`${missingApprovals} ${missingApprovals === 1 ? "decision" : "decisions"} without approval reference or ticket`}
            title="No approval reference or ticket"
            pressed={evidenceView === "missing"}
            onClick={() =>
              setEvidenceView(evidenceView === "missing" ? "all" : "missing")
            }
          />
        )}
        <VpwSummaryItem
          label="Review due"
          ariaLabel={`Review due · ${reviewDue}`}
          value={reviewDue}
          disabled={waiversLoading}
          pressed={view === "needs-review"}
          onClick={() =>
            setView(view === "needs-review" ? "all" : "needs-review")
          }
        />
        <VpwSummaryItem
          label="Expiring in 30 days"
          ariaLabel={`Expiring in 30 days · ${expiringSoon}`}
          value={expiringSoon}
          disabled={waiversLoading}
          pressed={view === "expiring"}
          onClick={() => setView(view === "expiring" ? "all" : "expiring")}
        />
        <VpwSummaryItem label="Accepted findings" value={acceptedFindings} />
      </VpwCommandPanel>
    </VpwSection>
  )
}
