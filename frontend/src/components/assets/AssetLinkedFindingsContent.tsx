import { Link } from "@/lib/router"
import { Database } from "lucide-react"

import type { AssetPublic, FindingPublic } from "../../api-client"
import { formatLabel as labelize, optionalText } from "../../lib/ui-copy"
import { selectedProjectRouteSearch } from "../../workbench/selected-project-search"
import { Button } from "../ui/button"
import {
  RiskBadge,
  StatusLozenge,
  VpwDataTable,
  type VpwDataTableColumn,
  VpwEmptyState,
  VpwSkeletonStack,
  VpwStatusBanner,
  VpwTableCard,
} from "../vpw"
import { assetFindingsHref } from "./asset-model"

export function AssetLinkedFindingsContent({
  assetFindings,
  assetFindingsError,
  assetFindingsLoading,
  onRefresh,
  selectedAsset,
}: {
  assetFindings: FindingPublic[]
  assetFindingsError: string
  onRefresh: () => void
  assetFindingsLoading: boolean
  selectedAsset: AssetPublic
}) {
  const findingColumns: readonly VpwDataTableColumn<FindingPublic>[] = [
    {
      cell: (finding) => <RiskBadge level={finding.priority} />,
      header: "Priority",
      id: "priority",
      width: "7rem",
    },
    {
      cell: (finding) => (
        <Link
          className="font-mono text-sm font-semibold text-[var(--vpw-text-primary)] underline underline-offset-4"
          params={{ findingId: finding.id }}
          search={selectedProjectRouteSearch(finding.project_id)}
          to="/findings/$findingId"
        >
          {finding.cve_id}
        </Link>
      ),
      header: "CVE",
      id: "cve",
      width: "10rem",
    },
    {
      cell: (finding) => optionalText(finding.component_name),
      header: "Component",
      id: "component",
    },
    {
      cell: (finding) => (
        <StatusLozenge
          label={labelize(finding.status)}
          status={finding.status}
        />
      ),
      header: "Status",
      id: "status",
      width: "8rem",
    },
  ]

  const countMismatch =
    selectedAsset.finding_count != null &&
    selectedAsset.finding_count !== assetFindings.length
  return (
    <VpwTableCard
      actions={
        <div className="flex flex-wrap gap-2">
          {assetFindingsError || countMismatch ? (
            <Button
              type="button"
              disabled={assetFindingsLoading}
              onClick={onRefresh}
            >
              Refresh inventory and findings
            </Button>
          ) : null}
          <Button asChild variant="outline">
            <a href={assetFindingsHref(selectedAsset)}>Open findings</a>
          </Button>
        </div>
      }
      title={
        assetFindingsLoading
          ? "Loading findings…"
          : assetFindingsError
            ? "Linked findings"
            : `${assetFindings.length} linked ${assetFindings.length === 1 ? "finding" : "findings"}`
      }
    >
      {assetFindingsError ? (
        <VpwStatusBanner title="Asset findings unavailable" tone="critical">
          {assetFindingsError}
          {assetFindings.length ? " Showing previous results." : ""}
        </VpwStatusBanner>
      ) : null}
      {assetFindingsLoading ? <VpwSkeletonStack rows={4} /> : null}
      {!assetFindingsLoading && !assetFindingsError && countMismatch ? (
        <VpwStatusBanner title="Inventory count differs" tone="warning">
          Inventory count {selectedAsset.finding_count} · records returned{" "}
          {assetFindings.length}. Refresh to check both counts.
        </VpwStatusBanner>
      ) : null}
      {!assetFindingsLoading &&
      !assetFindingsError &&
      !countMismatch &&
      assetFindings.length === 0 ? (
        <VpwEmptyState
          description="Import occurrence data that references this asset."
          icon={<Database aria-hidden="true" />}
          title={`No findings for ${selectedAsset.name}`}
        />
      ) : null}
      {assetFindings.length > 0 ? (
        <VpwDataTable
          caption="Asset findings table"
          columns={findingColumns}
          data={assetFindings}
          density="compact"
          getRowKey={(finding) => finding.id}
          minWidth="560px"
        />
      ) : null}
    </VpwTableCard>
  )
}
