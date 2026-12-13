import { Link } from "@/lib/router"
import { AlertTriangle, ExternalLink, Plus } from "lucide-react"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import {
  VpwCommandPanel,
  VpwSection,
  VpwToolbar,
  VpwToolbarGroup,
} from "@/components/vpw"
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
    <VpwSection className="waivers-command-section">
      <VpwCommandPanel
        actions={
          <VpwToolbar
            className="waivers-command-actions"
            label="Risk Acceptance actions"
            variant="plain"
          >
            <VpwToolbarGroup className="waivers-command-actions__group">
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
                  Open accepted findings
                </Link>
              </Button>
            </VpwToolbarGroup>
          </VpwToolbar>
        }
        title="Decision deadlines"
        description="Project totals · Select a count to narrow the register."
      >
        <VpwToolbarGroup>
          {missingApprovals > 0 && !waiversLoading && (
            <Button
              type="button"
              className="missing-evidence"
              aria-pressed={evidenceView === "missing"}
              onClick={() =>
                setEvidenceView(evidenceView === "missing" ? "all" : "missing")
              }
              variant="outline"
            >
              <AlertTriangle aria-hidden="true" />
              {missingApprovals}{" "}
              {missingApprovals === 1 ? "decision" : "decisions"} without
              approval reference or ticket
            </Button>
          )}
          <Button
            type="button"
            aria-pressed={view === "needs-review"}
            variant="outline"
            disabled={waiversLoading}
            onClick={() =>
              setView(view === "needs-review" ? "all" : "needs-review")
            }
          >
            Review due · {reviewDue}
          </Button>
          <Button
            type="button"
            aria-pressed={view === "expiring"}
            variant="outline"
            disabled={waiversLoading}
            onClick={() => setView(view === "expiring" ? "all" : "expiring")}
          >
            Expiring in 30 days · {expiringSoon}
          </Button>
          <span className="text-sm">
            {activeWaivers} active · {acceptedFindings} accepted{" "}
            {acceptedFindings === "1" ? "finding" : "findings"}
          </span>
        </VpwToolbarGroup>
      </VpwCommandPanel>
    </VpwSection>
  )
}
