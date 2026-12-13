import { Link } from "@/lib/router"
import {
  FileWarning,
  CalendarClock,
  CalendarCheck,
  ExternalLink,
  Plus,
  ShieldCheck,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { selectedProjectRouteSearch } from "@/workbench/selected-project-search"
import {
  MetricStrip,
  type MetricStripMetric,
  VpwCommandPanel,
  VpwSection,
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

  const metrics: MetricStripMetric[] = []
  if (missingApprovals > 0 || evidenceView === "missing") {
    metrics.push({
      icon: <FileWarning aria-hidden="true" />,
      label: "Missing reference",
      value: missingApprovals,
      tone: missingApprovals ? "warning" : "neutral",
      ariaLabel: `Missing reference · ${missingApprovals} ${missingApprovals === 1 ? "decision" : "decisions"} without approval reference or ticket`,
      filter: {
        title: "No approval reference or ticket",
        pressed: evidenceView === "missing",
        onClick: () =>
          setEvidenceView(evidenceView === "missing" ? "all" : "missing"),
      },
    })
  }
  metrics.push(
    {
      icon: <CalendarCheck aria-hidden="true" />,
      label: "Review due",
      value: reviewDue,
      tone: Number(reviewDue) > 0 ? "warning" : "neutral",
      ariaLabel: `Review due · ${reviewDue}`,
      filter: {
        pressed: view === "needs-review",
        onClick: () =>
          setView(view === "needs-review" ? "all" : "needs-review"),
      },
    },
    {
      icon: <CalendarClock aria-hidden="true" />,
      label: "Expiring in 30 days",
      value: expiringSoon,
      tone: Number(expiringSoon) > 0 ? "warning" : "neutral",
      ariaLabel: `Expiring in 30 days · ${expiringSoon}`,
      filter: {
        pressed: view === "expiring",
        onClick: () => setView(view === "expiring" ? "all" : "expiring"),
      },
    },
    {
      icon: <ShieldCheck aria-hidden="true" />,
      label: "Accepted findings",
      value: acceptedFindings,
      tone: "info",
    },
  )
  return (
    <VpwSection>
      <VpwCommandPanel
        variant="summary"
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
        <MetricStrip
          aria-label="Decision summary"
          numeric
          loading={waiversLoading}
          metrics={metrics}
        />
      </VpwCommandPanel>
    </VpwSection>
  )
}
