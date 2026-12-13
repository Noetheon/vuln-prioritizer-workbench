import { Pencil, RefreshCw } from "lucide-react"
import type { ReactNode } from "react"

import type { AssetPublic } from "../../api-client"
import { Button } from "../ui/button"
import { Tooltip, TooltipContent, TooltipTrigger } from "../ui/tooltip"
import { RiskBadge, StatusLozenge, type VpwDataTableColumn } from "../vpw"
import { formatLabel as labelize, optionalText } from "../../lib/ui-copy"
import type { AssetDrawerMode } from "./AssetsRoute"
import { formatDateTime, scoreStatusLabel } from "./asset-model"

type BuildAssetColumnsArgs = {
  assetActionLoading: boolean
  openAssetDrawer: (
    mode: Exclude<AssetDrawerMode, null>,
    asset?: AssetPublic,
  ) => void
  recalculateAsset: (asset: AssetPublic) => Promise<void>
  selectedAssetId: string
  setSelectedAssetId: (assetId: string) => void
  startEditAsset: (asset: AssetPublic) => void
}

export function buildAssetColumns({
  assetActionLoading,
  openAssetDrawer,
  recalculateAsset,
  selectedAssetId,
  setSelectedAssetId,
  startEditAsset,
}: BuildAssetColumnsArgs): readonly VpwDataTableColumn<AssetPublic>[] {
  return [
    {
      cell: (asset) => (
        <Button
          aria-label={assetSelectionLabel(asset)}
          aria-current={selectedAssetId === asset.id ? "true" : undefined}
          className="h-auto max-w-full justify-start whitespace-normal [overflow-wrap:anywhere] px-2 py-1 text-left"
          onClick={() => openAssetDrawer("detail", asset)}
          type="button"
          variant="ghost"
        >
          <span className="grid min-w-0 gap-0.5">
            <span className="font-semibold text-[var(--vpw-text-primary)] underline underline-offset-4 decoration-dotted">
              {asset.name}
            </span>
            {(asset.target_ref ?? asset.asset_key) !== asset.name && (
              <span className="asset-reference font-mono text-xs text-[var(--vpw-text-muted)]">
                {asset.target_ref ?? asset.asset_key}
              </span>
            )}
          </span>
        </Button>
      ),
      className: "min-w-0",
      header: "Asset / target ref",
      id: "asset",
      width: "21%",
    },
    {
      cell: (asset) => (
        <div className="grid gap-1 whitespace-normal break-words">
          <span>{optionalText(asset.business_service)}</span>
          <span className="text-xs text-muted-foreground">
            {optionalText(asset.owner)}
          </span>
        </div>
      ),
      className: "min-w-32",
      header: "Service / Owner",
      id: "service-owner",
      width: "17%",
    },
    {
      cell: (asset) => (
        <div className="grid gap-1">
          <span>{labelize(asset.environment)}</span>
          <span
            className={
              asset.exposure === "internet-facing"
                ? "asset-external font-semibold"
                : "text-muted-foreground"
            }
          >
            {labelize(asset.exposure)}
          </span>
        </div>
      ),
      className: "min-w-36",
      header: "Environment / Exposure",
      id: "environment-exposure",
      mobileFullWidth: true,
      width: "16%",
    },
    {
      cell: (asset) => <RiskBadge level={asset.criticality} />,
      className: "min-w-24",
      header: "Criticality",
      id: "criticality",
      width: "8%",
    },
    {
      cell: (asset) =>
        asset.finding_count == null ? (
          "Unavailable"
        ) : (
          <Button
            type="button"
            variant="link"
            aria-label={`Open linked findings for ${asset.name} (${asset.finding_count})`}
            className="tabular-nums underline underline-offset-4"
            onClick={() => openAssetDrawer("linked-findings", asset)}
          >
            {asset.finding_count}
          </Button>
        ),
      className: "min-w-24 text-right",
      headerClassName: "text-right",
      header: "Findings",
      id: "findings",
      width: "10%",
    },
    {
      cell: (asset) => (
        <div className="grid min-w-28 gap-1">
          <StatusLozenge
            label={scoreStatusLabel(asset)}
            status={asset.rescore_needed ? "review_due" : "fresh"}
          />
          <span className="text-xs text-[var(--vpw-text-muted)]">
            {formatDateTime(asset.updated_at)}
          </span>
        </div>
      ),
      className: "min-w-32",
      header: "Status",
      id: "status",
      width: "15%",
    },
    {
      cell: (asset) => (
        <AssetTableActions
          asset={asset}
          assetActionLoading={assetActionLoading}
          recalculateAsset={recalculateAsset}
          setSelectedAssetId={setSelectedAssetId}
          startEditAsset={startEditAsset}
        />
      ),
      className: "min-w-[6.25rem] text-right",
      header: "Actions",
      headerClassName: "text-right",
      id: "actions",
      width: "6.25rem",
    },
  ]
}

function assetSelectionLabel(asset: AssetPublic): string {
  const target = asset.target_ref ?? asset.asset_key
  if (!target || target === asset.name) {
    return `View details for ${asset.name}`
  }
  return `View details for ${asset.name}, target ${target}`
}

function AssetTableAction({
  children,
  label,
}: {
  children: ReactNode
  label: string
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>{children}</TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  )
}

function AssetTableActions({
  asset,
  assetActionLoading,
  recalculateAsset,
  setSelectedAssetId,
  startEditAsset,
}: Omit<BuildAssetColumnsArgs, "selectedAssetId" | "openAssetDrawer"> & {
  asset: AssetPublic
}) {
  return (
    <div className="vpw-table-actions">
      <AssetTableAction label="Edit asset">
        <Button
          aria-label={`Edit ${asset.name}`}
          className="vpw-table-action-button"
          onClick={() => {
            setSelectedAssetId(asset.id)
            startEditAsset(asset)
          }}
          size="icon-sm"
          type="button"
          variant="outline"
        >
          <Pencil aria-hidden="true" />
        </Button>
      </AssetTableAction>
      <AssetTableAction label="Recalculate asset">
        <Button
          aria-label={`Recalculate ${asset.name}`}
          className="vpw-table-action-button"
          disabled={assetActionLoading || (asset.finding_count ?? 0) === 0}
          onClick={() => void recalculateAsset(asset)}
          size="icon-sm"
          type="button"
          variant="outline"
        >
          <RefreshCw aria-hidden="true" />
        </Button>
      </AssetTableAction>
    </div>
  )
}
