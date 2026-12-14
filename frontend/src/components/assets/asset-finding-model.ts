import type { AssetPublic, FindingPublic } from "../../api-client"
import {
  assetFindingsUrlSearch,
  searchStringFromUrlSearch,
} from "../../workbench/selected-project-search"

export function matchesAsset(finding: FindingPublic, asset: AssetPublic) {
  return (
    finding.asset_id === asset.id ||
    finding.asset_key === asset.asset_key ||
    finding.asset_name === asset.name
  )
}

export function findingAssetLabel(finding: FindingPublic) {
  return (
    finding.asset_name ??
    finding.asset_key ??
    finding.business_service ??
    "Unmapped asset"
  )
}

export function assetFindingsHref(asset: AssetPublic) {
  const search = searchStringFromUrlSearch({
    ...assetFindingsUrlSearch({
      assetId: asset.id,
      assetKey: asset.asset_key,
      projectId: asset.project_id,
    }),
    status: "all",
  })
  return `/triage?${search}`
}
