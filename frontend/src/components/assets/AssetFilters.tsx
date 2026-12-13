import { BriefcaseBusiness, FilterX, RotateCcw, Server } from "lucide-react"

import type { ProjectPublic } from "../../api-client"
import { Button } from "../ui/button"
import {
  VpwEmptyState,
  VpwField,
  VpwFilterBar,
  VpwPanel,
  VpwSection,
  VpwSearchControl,
  VpwSelectControl,
  VpwSkeletonStack,
  VpwTableCard,
} from "../vpw"
import { Link } from "@/lib/router"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { AssetServiceRollup } from "./AssetServiceRollup"
import type { ServiceRollup } from "./asset-model"
import {
  criticalityOptions,
  environmentOptions,
  exposureOptions,
  type AssetFindingFilter,
  type AssetRescoreFilter,
} from "./asset-model"

const allOption = { label: "All", value: "all" }
const environmentFilterOptions = [
  allOption,
  ...environmentOptions.map((value) => ({
    label: labelizeFilter(value),
    value,
  })),
]
const exposureFilterOptions = [
  allOption,
  ...exposureOptions.map((value) => ({ label: labelizeFilter(value), value })),
]
const criticalityFilterOptions = [
  allOption,
  ...criticalityOptions.map((value) => ({
    label: labelizeFilter(value),
    value,
  })),
]
const findingFilterOptions = [
  allOption,
  { label: "Linked", value: "linked" },
  { label: "None", value: "none" },
]
const rescoreFilterOptions = [
  allOption,
  { label: "Needed", value: "needed" },
  { label: "Current", value: "current" },
]

export function AssetInventoryShell({
  serviceGroup,
  setServiceGroup,
  serviceRollups,
  assetCriticalityFilter,
  assetEnvironmentFilter,
  assetExposureFilter,
  assetFindingFilter,
  assetHasActiveFilters,
  assetOwnerFilter,
  assetRecordsTotal,
  assetRescoreFilter,
  assetSearchFilter,
  assetServiceFilter,
  assetsLoading,
  assetsUnavailable,
  children,
  clearAssetFilters,
  hasAssets,
  openImportAssets,
  projectLoading,
  projects,
  selectedProject,
  setAssetCriticalityFilter,
  setAssetEnvironmentFilter,
  setAssetExposureFilter,
  setAssetFindingFilter,
  setAssetOwnerFilter,
  setAssetRescoreFilter,
  setAssetSearchFilter,
  setAssetServiceFilter,
}: {
  serviceGroup: string | null
  setServiceGroup: (value: string | null) => void
  serviceRollups: ServiceRollup[]
  assetCriticalityFilter: string
  assetEnvironmentFilter: string
  assetExposureFilter: string
  assetFindingFilter: AssetFindingFilter
  assetHasActiveFilters: boolean
  assetOwnerFilter: string
  assetRecordsTotal: number
  assetRescoreFilter: AssetRescoreFilter
  assetSearchFilter: string
  assetServiceFilter: string
  assetsLoading: boolean
  assetsUnavailable: boolean
  children: ReactNode
  clearAssetFilters: () => void
  hasAssets: boolean
  openImportAssets: () => void
  projectLoading: boolean
  projects: ProjectPublic[]
  selectedProject: ProjectPublic | null
  setAssetCriticalityFilter: (value: string) => void
  setAssetEnvironmentFilter: (value: string) => void
  setAssetExposureFilter: (value: string) => void
  setAssetFindingFilter: (value: AssetFindingFilter) => void
  setAssetOwnerFilter: (value: string) => void
  setAssetRescoreFilter: (value: AssetRescoreFilter) => void
  setAssetSearchFilter: (value: string) => void
  setAssetServiceFilter: (value: string) => void
}) {
  const [expanded, setExpanded] = useState(false)
  useEffect(() => {
    const wide = window.matchMedia("(min-width: 105rem)")
    const update = () => setExpanded(wide.matches)
    update()
    wide.addEventListener("change", update)
    return () => wide.removeEventListener("change", update)
  }, [])
  const [grouped, setGrouped] = useState(false)
  const more = useRef<HTMLButtonElement>(null)
  const view = useRef<HTMLButtonElement>(null)
  const applied = [
    {
      label: "Service",
      value: assetServiceFilter,
      clear: () => setAssetServiceFilter(""),
    },
    {
      label: "Owner",
      value: assetOwnerFilter,
      clear: () => setAssetOwnerFilter(""),
    },
    {
      label: "Environment",
      value: assetEnvironmentFilter === "all" ? "" : assetEnvironmentFilter,
      clear: () => setAssetEnvironmentFilter("all"),
    },
    {
      label: "Criticality",
      value: assetCriticalityFilter === "all" ? "" : assetCriticalityFilter,
      clear: () => setAssetCriticalityFilter("all"),
    },
    {
      label: "Findings",
      value: assetFindingFilter === "all" ? "" : assetFindingFilter,
      clear: () => setAssetFindingFilter("all"),
    },
    {
      label: "Rescore",
      value: assetRescoreFilter === "all" ? "" : assetRescoreFilter,
      clear: () => setAssetRescoreFilter("all"),
    },
  ].filter((f) => f.value)
  return (
    <VpwSection className="assets-inventory-shell">
      <VpwPanel className="asset-query" padded={false}>
        <VpwFilterBar
          className="assets-filter-bar"
          actions={
            <Button
              aria-label="Reset asset filters"
              disabled={!assetHasActiveFilters}
              onClick={clearAssetFilters}
              type="button"
              variant="outline"
            >
              <RotateCcw aria-hidden="true" />
              <span className="max-sm:sr-only">Reset</span>
            </Button>
          }
          onSearchChange={setAssetSearchFilter}
          searchClassName="vpw-filter-field--md"
          searchLabel="Asset search"
          searchPlaceholder="Name or key"
          searchTitle="Asset"
          searchValue={assetSearchFilter}
        >
          <VpwField className="vpw-filter-field--sm" label="Exposure">
            <VpwSelectControl
              ariaLabel="Asset exposure filter"
              onValueChange={setAssetExposureFilter}
              options={exposureFilterOptions}
              value={assetExposureFilter}
            />
          </VpwField>
          <Button
            type="button"
            ref={more}
            variant="outline"
            aria-expanded={expanded}
            aria-controls="asset-more"
            onClick={() => setExpanded(!expanded)}
          >
            <span>
              <span className="max-sm:hidden">
                {expanded ? "Fewer filters" : "More filters"}
              </span>
              <span className="sm:hidden">Filters</span>
              {applied.length > 0 ? ` (${applied.length})` : ""}
            </span>
          </Button>
          <fieldset className="asset-switch" aria-label="Inventory view">
            <Button
              size="sm"
              variant="ghost"
              type="button"
              aria-pressed={!grouped}
              onClick={() => setGrouped(false)}
            >
              Assets
            </Button>
            <Button
              size="sm"
              variant="ghost"
              type="button"
              ref={view}
              aria-pressed={grouped}
              onClick={() => setGrouped(true)}
            >
              By service
            </Button>
          </fieldset>
        </VpwFilterBar>
        <fieldset
          id="asset-more"
          className="min-w-0"
          aria-label="Additional asset filters"
          hidden={!expanded}
          onKeyDown={(event) => {
            if (event.key === "Escape" && !event.defaultPrevented) {
              event.preventDefault()
              setExpanded(false)
              more.current?.focus()
            }
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
            <VpwField className="vpw-filter-field--md" label="Service">
              <VpwSearchControl
                aria-label="Asset service filter"
                onChange={(event) => setAssetServiceFilter(event.target.value)}
                placeholder="Filter by service"
                value={assetServiceFilter}
              />
            </VpwField>
            <VpwField className="vpw-filter-field--md" label="Owner">
              <VpwSearchControl
                aria-label="Asset owner filter"
                onChange={(event) => setAssetOwnerFilter(event.target.value)}
                placeholder="Filter by owner"
                value={assetOwnerFilter}
              />
            </VpwField>
            <VpwField className="vpw-filter-field--sm" label="Environment">
              <VpwSelectControl
                ariaLabel="Asset environment filter"
                onValueChange={setAssetEnvironmentFilter}
                options={environmentFilterOptions}
                value={assetEnvironmentFilter}
              />
            </VpwField>
            <VpwField className="vpw-filter-field--sm" label="Criticality">
              <VpwSelectControl
                ariaLabel="Asset criticality filter"
                onValueChange={setAssetCriticalityFilter}
                options={criticalityFilterOptions}
                value={assetCriticalityFilter}
              />
            </VpwField>
            <VpwField className="vpw-filter-field--sm" label="Findings">
              <VpwSelectControl
                ariaLabel="Asset finding linkage filter"
                onValueChange={(value) =>
                  setAssetFindingFilter(value as AssetFindingFilter)
                }
                options={findingFilterOptions}
                value={assetFindingFilter}
              />
            </VpwField>
            <VpwField className="vpw-filter-field--sm" label="Rescore">
              <VpwSelectControl
                ariaLabel="Asset rescore filter"
                onValueChange={(value) =>
                  setAssetRescoreFilter(value as AssetRescoreFilter)
                }
                options={rescoreFilterOptions}
                value={assetRescoreFilter}
              />
            </VpwField>
          </div>
        </fieldset>
      </VpwPanel>
      {(serviceGroup !== null || applied.length > 0) && (
        <div className="flex flex-wrap gap-2">
          {serviceGroup !== null && (
            <Button
              className="h-auto max-w-full whitespace-normal break-all"
              variant="outline"
              size="sm"
              onClick={() => {
                setServiceGroup(null)
                view.current?.focus()
              }}
            >
              Clear group · {serviceGroup || "No service assigned"} ×
            </Button>
          )}
          {applied.map((f) => (
            <Button
              className="h-auto max-w-full whitespace-normal break-all"
              key={f.label}
              variant="outline"
              size="sm"
              onClick={() => {
                f.clear()
                more.current?.focus()
              }}
            >
              Remove {f.label} · {f.value} ×
            </Button>
          ))}
        </div>
      )}

      {projects.length === 0 && !projectLoading ? (
        <VpwEmptyState
          action={
            <Button asChild>
              <Link to="/projects">Create project</Link>
            </Button>
          }
          icon={<BriefcaseBusiness aria-hidden="true" />}
          title="No projects yet"
          description="Create a project before managing asset context."
        />
      ) : null}

      {!assetsUnavailable &&
      !projectLoading &&
      !assetsLoading &&
      selectedProject &&
      assetRecordsTotal === 0 ? (
        <VpwEmptyState
          action={
            <Button onClick={openImportAssets} type="button" variant="outline">
              Import asset context
            </Button>
          }
          icon={<Server aria-hidden="true" />}
          title="No asset context yet"
          description="Import asset context to improve prioritization and ownership."
        />
      ) : null}

      {!assetsLoading &&
      selectedProject &&
      assetRecordsTotal > 0 &&
      !hasAssets ? (
        <VpwEmptyState
          action={
            <Button
              disabled={!assetHasActiveFilters}
              onClick={clearAssetFilters}
              type="button"
              variant="outline"
            >
              <RotateCcw aria-hidden="true" />
              Reset filters
            </Button>
          }
          icon={<FilterX aria-hidden="true" />}
          title="No matching assets"
          description="Adjust the register filters to return to the project asset list."
        />
      ) : null}

      {assetsLoading ? (
        <VpwTableCard
          className="assets-table-card"
          description="Loading the asset rows for the selected project and filters."
          title="Asset register"
        >
          <VpwSkeletonStack rows={6} />
        </VpwTableCard>
      ) : null}

      {grouped && hasAssets ? (
        <AssetServiceRollup
          serviceRollups={serviceRollups}
          onGroup={(id) => {
            setServiceGroup(id)
            setGrouped(false)
            view.current?.focus()
          }}
        />
      ) : (
        children
      )}
    </VpwSection>
  )
}

function labelizeFilter(value: string) {
  return value
    .split("-")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ")
}
