import "@/styles/assets.css"

import { Link } from "@/lib/router"
import { Activity, FileInput, ListChecks, Plus } from "lucide-react"
import type { Dispatch, FormEvent, SetStateAction } from "react"

import type {
  AssetPublic,
  FindingPublic,
  ProjectPublic,
  ProviderStatusPublic,
} from "../../api-client"
import { Button } from "../ui/button"
import { selectedProjectRouteSearch } from "../../workbench/selected-project-search"
import {
  VpwPageContainer,
  VpwSection,
  VpwStatusBanner,
  VpwCommandPanel,
} from "../vpw"
import { AssetDrawer } from "./AssetDrawer"
import { AssetInventoryShell } from "./AssetFilters"

import { AssetSummaryCards } from "./AssetSummaryCards"
import { AssetTable } from "./AssetTable"
import type {
  AssetFindingFilter,
  AssetFormState,
  AssetRescoreFilter,
  AssetSummary,
  ServiceRollup,
} from "./asset-model"

export type AssetDrawerMode =
  | "detail"
  | "create"
  | "edit"
  | "import"
  | "linked-findings"
  | null

export type AssetsWorkbenchProps = {
  activeProjectLabel: string
  assetActionLoading: boolean
  assetContextFile: File | null
  assetDrawerMode: AssetDrawerMode
  assetFindings: FindingPublic[]
  assetFindingsError: string
  assetFindingsLoading: boolean
  assetCriticalityFilter: string
  assetEnvironmentFilter: string
  assetExposureFilter: string
  assetFindingFilter: AssetFindingFilter
  assetHasActiveFilters: boolean
  assetMessage: string
  assetOwnerFilter: string
  assetRecordsTotal: number
  assetRescoreFilter: AssetRescoreFilter
  assetSearchFilter: string
  assets: AssetPublic[]
  assetsError: string
  assetsUnavailable: boolean
  assetsLoading: boolean
  serviceGroup: string | null
  setServiceGroup: (value: string | null) => void
  assetServiceFilter: string
  assetSummary: AssetSummary
  clearAssetFilters: () => void
  closeAssetDrawer: () => void
  createAsset: (event: FormEvent<HTMLFormElement>) => Promise<void>
  createError: string
  createForm: AssetFormState
  editError: string
  editForm: AssetFormState
  editingAssetId: string
  importAssetContext: (event: FormEvent<HTMLFormElement>) => Promise<void>
  openAssetDrawer: (
    mode: Exclude<AssetDrawerMode, null>,
    asset?: AssetPublic,
  ) => void
  projectLoading: boolean
  projects: ProjectPublic[]
  providerStatus: ProviderStatusPublic | null
  recalculateAsset: (asset: AssetPublic) => Promise<void>
  refreshAssets: (preferredAssetId?: string) => Promise<void>
  saveAsset: (event: FormEvent<HTMLFormElement>) => Promise<void>
  selectedAsset: AssetPublic | null
  selectedAssetId: string
  selectedHighestPriority: string
  selectedProject: ProjectPublic | null
  selectedProjectId: string
  serviceRollups: ServiceRollup[]
  setAssetCriticalityFilter: Dispatch<SetStateAction<string>>
  setAssetContextFile: Dispatch<SetStateAction<File | null>>
  setAssetEnvironmentFilter: Dispatch<SetStateAction<string>>
  setAssetExposureFilter: Dispatch<SetStateAction<string>>
  setAssetFindingFilter: Dispatch<SetStateAction<AssetFindingFilter>>
  setAssetOwnerFilter: Dispatch<SetStateAction<string>>
  setAssetRescoreFilter: Dispatch<SetStateAction<AssetRescoreFilter>>
  setAssetSearchFilter: Dispatch<SetStateAction<string>>
  setAssetServiceFilter: Dispatch<SetStateAction<string>>
  setCreateForm: Dispatch<SetStateAction<AssetFormState>>
  setEditForm: Dispatch<SetStateAction<AssetFormState>>
  setSelectedAssetId: Dispatch<SetStateAction<string>>
  startEditAsset: (asset: AssetPublic) => void
}

export function AssetsWorkbench(state: AssetsWorkbenchProps) {
  const projectSearch = selectedProjectRouteSearch(state.selectedProjectId)

  return (
    <VpwPageContainer className="assets-workbench vpw-page-stack px-0 py-0">
      <VpwSection>
        <VpwCommandPanel
          variant="summary"
          title={
            <span role="status">
              {state.assetsUnavailable
                ? "Assets unavailable"
                : state.assetsLoading || state.projectLoading
                  ? "Loading assets…"
                  : state.assetSummary.total === state.assetRecordsTotal
                    ? `${state.assetRecordsTotal} ${state.assetRecordsTotal === 1 ? "asset" : "assets"}`
                    : `${state.assetSummary.total} of ${state.assetRecordsTotal} ${state.assetRecordsTotal === 1 ? "asset" : "assets"}`}
            </span>
          }
          actions={
            <>
              <Button
                disabled={state.projects.length === 0}
                onClick={() => state.openAssetDrawer("create")}
                type="button"
              >
                <Plus aria-hidden="true" data-icon="inline-start" />
                Add asset
              </Button>
              <Button
                disabled={state.projects.length === 0}
                onClick={() => state.openAssetDrawer("import")}
                type="button"
                variant="outline"
              >
                <FileInput aria-hidden="true" data-icon="inline-start" />
                Import assets
              </Button>
              <Button asChild variant="outline">
                <Link search={projectSearch} to="/triage">
                  <ListChecks aria-hidden="true" data-icon="inline-start" />
                  View findings
                </Link>
              </Button>
              <Button
                aria-label="Refresh assets"
                disabled={state.assetsLoading}
                onClick={() => void state.refreshAssets(state.selectedAssetId)}
                type="button"
                variant="outline"
              >
                <Activity aria-hidden="true" data-icon="inline-start" />
                Refresh
              </Button>
            </>
          }
        >
          {!state.assetsUnavailable &&
            !state.assetsLoading &&
            !state.projectLoading && (
              <AssetSummaryCards
                assetSummary={state.assetSummary}
                unassigned={
                  state.assets.filter((asset) => !asset.owner?.trim()).length
                }
                exposure={state.assetExposureFilter}
                setExposure={state.setAssetExposureFilter}
              />
            )}
        </VpwCommandPanel>
      </VpwSection>

      {state.assetsError ? (
        <VpwStatusBanner
          title={
            state.assetsUnavailable
              ? "Could not load inventory"
              : "Asset action failed"
          }
          tone="critical"
        >
          {state.assetsError}
          {state.assetsUnavailable ? " Use Refresh to try again." : null}
        </VpwStatusBanner>
      ) : null}
      {state.assetMessage ? (
        <VpwStatusBanner title="Asset context updated" tone="success">
          {state.assetMessage}
        </VpwStatusBanner>
      ) : null}
      {state.projectLoading || state.assetsLoading ? (
        <VpwStatusBanner title="Loading asset context" tone="info">
          Refreshing project assets and linked finding counts.
        </VpwStatusBanner>
      ) : null}

      <AssetInventoryShell
        key={state.selectedProjectId}
        serviceGroup={state.serviceGroup}
        setServiceGroup={state.setServiceGroup}
        serviceRollups={state.serviceRollups}
        assetCriticalityFilter={state.assetCriticalityFilter}
        assetEnvironmentFilter={state.assetEnvironmentFilter}
        assetExposureFilter={state.assetExposureFilter}
        assetFindingFilter={state.assetFindingFilter}
        assetHasActiveFilters={state.assetHasActiveFilters}
        assetOwnerFilter={state.assetOwnerFilter}
        assetRecordsTotal={state.assetRecordsTotal}
        assetRescoreFilter={state.assetRescoreFilter}
        assetSearchFilter={state.assetSearchFilter}
        assetServiceFilter={state.assetServiceFilter}
        assetsLoading={state.assetsLoading}
        assetsUnavailable={state.assetsUnavailable}
        clearAssetFilters={state.clearAssetFilters}
        hasAssets={state.assets.length > 0}
        openImportAssets={() => state.openAssetDrawer("import")}
        projectLoading={state.projectLoading}
        projects={state.projects}
        selectedProject={state.selectedProject}
        setAssetCriticalityFilter={state.setAssetCriticalityFilter}
        setAssetEnvironmentFilter={state.setAssetEnvironmentFilter}
        setAssetExposureFilter={state.setAssetExposureFilter}
        setAssetFindingFilter={state.setAssetFindingFilter}
        setAssetOwnerFilter={state.setAssetOwnerFilter}
        setAssetRescoreFilter={state.setAssetRescoreFilter}
        setAssetSearchFilter={state.setAssetSearchFilter}
        setAssetServiceFilter={state.setAssetServiceFilter}
      >
        {state.assets.length > 0 ? (
          <AssetTable
            assetActionLoading={state.assetActionLoading}
            assets={state.assets}
            openAssetDrawer={state.openAssetDrawer}
            recalculateAsset={state.recalculateAsset}
            selectedAssetId={state.selectedAssetId}
            setSelectedAssetId={state.setSelectedAssetId}
            startEditAsset={state.startEditAsset}
          />
        ) : null}
      </AssetInventoryShell>

      <AssetDrawer state={state} />
    </VpwPageContainer>
  )
}
