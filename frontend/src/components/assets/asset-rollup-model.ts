import type { AssetPublic } from "../../api-client"

import { serviceKey } from "./asset-filter-model.ts"

function isHighOrCritical(asset: AssetPublic) {
  return asset.criticality === "high" || asset.criticality === "critical"
}

export type AssetSummary = {
  highOrCritical: number
  internetFacing: number
  linkedFindings: number | null
  rescoreNeeded: number
  total: number
}

export function summarizeAssets(assets: readonly AssetPublic[]): AssetSummary {
  const total = assets.length
  return {
    highOrCritical: assets.filter(isHighOrCritical).length,
    internetFacing: assets.filter(
      (asset) => asset.exposure === "internet-facing",
    ).length,
    linkedFindings: assets.some((asset) => asset.finding_count == null)
      ? null
      : assets.reduce(
          (totalFindings, asset) => totalFindings + (asset.finding_count ?? 0),
          0,
        ),
    rescoreNeeded: assets.filter((asset) => asset.rescore_needed).length,
    total,
  }
}

export type ServiceRollup = {
  assetCount: number
  criticalAssets: number
  exposure: string
  findings: number | null
  id: string
  label: string
  owner: string
}

export function buildServiceRollups(
  assets: readonly AssetPublic[],
): ServiceRollup[] {
  const groups = new Map<
    string,
    {
      owners: Set<string>
      exposures: Set<string>
      findings: number | null
      assetCount: number
      criticalAssets: number
    }
  >()
  for (const asset of assets) {
    const id = serviceKey(asset)
    const group = groups.get(id) ?? {
      owners: new Set<string>(),
      exposures: new Set<string>(),
      findings: 0,
      assetCount: 0,
      criticalAssets: 0,
    }
    group.assetCount++
    group.findings =
      group.findings == null || asset.finding_count == null
        ? null
        : group.findings + asset.finding_count
    if (isHighOrCritical(asset)) group.criticalAssets++
    group.owners.add(asset.owner?.trim() || "Unassigned")
    group.exposures.add(asset.exposure || "unknown")
    groups.set(id, group)
  }

  return Array.from(groups, ([id, { owners, exposures, ...counts }]) => ({
    ...counts,
    id,
    label: id || "Unassigned service",
    owner: [...owners].sort().join(", "),
    exposure: [...exposures].sort().join(", "),
  })).sort(
    (a, b) =>
      b.criticalAssets - a.criticalAssets ||
      (b.findings ?? -1) - (a.findings ?? -1) ||
      a.id.localeCompare(b.id),
  )
}
