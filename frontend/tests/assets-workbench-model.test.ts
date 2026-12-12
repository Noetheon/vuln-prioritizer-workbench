import assert from "node:assert/strict"
import test from "node:test"

import type { AssetPublic, FindingPublic } from "../src/api-client"
import {
  assetFormFromAsset,
  assetUpdateBody,
} from "../src/components/assets/asset-form-model.ts"
import {
  defaultAssetFilters,
  filterAssets,
  hasActiveAssetFilters,
} from "../src/components/assets/asset-filter-model.ts"
import {
  activeProjectLabel,
  assetActionLoading,
  assetFiltersFromState,
  assetInventoryView,
  nextSelectedAssetId,
  selectedHighestPriority,
} from "../src/workbench/routes/assets-route-model.ts"

test("asset register filters match searchable identity fields", () => {
  const assets = [
    asset({ name: "checkout-web-01", asset_key: "checkout-01" }),
    asset({ name: "orders-api-01", asset_key: "orders-01" }),
    asset({ name: "worker", target_ref: "pkg:maven/log4j-core" }),
  ]

  assert.deepEqual(
    filterAssets(assets, { ...defaultAssetFilters, query: "orders" }).map(
      (entry) => entry.name,
    ),
    ["orders-api-01"],
  )
  assert.deepEqual(
    filterAssets(assets, { ...defaultAssetFilters, query: "log4j" }).map(
      (entry) => entry.name,
    ),
    ["worker"],
  )
})

test("asset register filters cover operational asset facets", () => {
  const assets = [
    asset({
      business_service: "checkout",
      criticality: "critical",
      environment: "production",
      exposure: "internet-facing",
      finding_count: 3,
      owner: "team-checkout",
      rescore_needed: true,
    }),
    asset({
      business_service: "catalog",
      criticality: "medium",
      environment: "development",
      exposure: "internal",
      finding_count: 0,
      owner: "team-catalog",
      rescore_needed: false,
    }),
  ]

  const filtered = filterAssets(assets, {
    ...defaultAssetFilters,
    criticality: "critical",
    environment: "production",
    exposure: "internet-facing",
    findings: "linked",
    owner: "checkout",
    rescore: "needed",
    service: "check",
  })

  assert.equal(filtered.length, 1)
  assert.equal(filtered[0]?.business_service, "checkout")
  assert.deepEqual(
    filterAssets(assets, { ...defaultAssetFilters, findings: "none" }).map(
      (entry) => entry.business_service,
    ),
    ["catalog"],
  )
})

test("asset register filter activity detects every non-default filter", () => {
  assert.equal(hasActiveAssetFilters(defaultAssetFilters), false)
  assert.equal(
    hasActiveAssetFilters({ ...defaultAssetFilters, exposure: "internal" }),
    true,
  )
  assert.equal(
    hasActiveAssetFilters({ ...defaultAssetFilters, query: " checkout " }),
    true,
  )
})

test("assets route model derives inventory and shell state", () => {
  const assets = [
    asset({ id: "asset-a", finding_count: 2, name: "checkout" }),
    asset({ id: "asset-b", finding_count: 0, name: "catalog" }),
  ]
  const filters = assetFiltersFromState({
    ...defaultAssetFilters,
    findings: "linked",
    owner: "",
    query: "",
    service: "",
  })
  const view = assetInventoryView(assets, filters)

  assert.deepEqual(
    view.assets.map((entry) => entry.id),
    ["asset-a"],
  )
  assert.equal(view.assetRecordsTotal, 2)
  assert.equal(view.hasAssetFilters, true)
  assert.equal(nextSelectedAssetId(view.assets, "asset-missing"), "asset-a")
  assert.equal(nextSelectedAssetId(view.assets, "asset-a"), "asset-a")
  assert.equal(
    activeProjectLabel({ name: "Online Shop" }, false),
    "Online Shop",
  )
  assert.equal(activeProjectLabel(null, true), "Loading")
  assert.equal(
    assetActionLoading({
      createPending: false,
      importPending: true,
      recalculatePending: false,
      updatePending: false,
    }),
    true,
  )
})

test("asset update omits an unchanged internal storage key", () => {
  const internalKey = `vpw-asset-identity-v2:${"a".repeat(64)}`
  const current = asset({ asset_key: internalKey, owner: "team-old" })
  const form = assetFormFromAsset(current)
  form.owner = "team-new"

  assert.deepEqual(assetUpdateBody(form, current.asset_key), {
    business_service: "payments",
    criticality: "medium",
    environment: "production",
    exposure: "internal",
    name: "asset",
    owner: "team-new",
    target_ref: "asset-key",
  })
})

function asset(overrides: Partial<AssetPublic>): AssetPublic {
  return {
    asset_key: "asset-key",
    business_service: "payments",
    created_at: "2026-05-22T00:00:00Z",
    criticality: "medium",
    environment: "production",
    exposure: "internal",
    finding_count: 0,
    id: crypto.randomUUID(),
    name: "asset",
    owner: "team-payments",
    project_id: "project-1",
    rescore_needed: false,
    target_ref: "asset-key",
    updated_at: "2026-05-22T00:00:00Z",
    ...overrides,
  }
}

test("service drill-down preserves exact IDs, missing assignments and stable owners", () => {
  const rows = [
    asset({
      id: "web",
      business_service: null,
      criticality: "high",
      finding_count: 4,
    }),
    asset({
      id: "app",
      business_service: "  ",
      criticality: "critical",
      finding_count: 6,
    }),
    asset({
      id: "foo",
      business_service: " API ",
      owner: "Team A",
      finding_count: 3,
    }),
    asset({ id: "bar", business_service: "API Gateway", finding_count: 7 }),
    asset({
      id: "db",
      business_service: "API",
      owner: "Team B",
      finding_count: 2,
    }),
  ]
  const view = (input: typeof rows) =>
    assetInventoryView(input, defaultAssetFilters)
  const all = view(rows)
  assert.equal(all.assetSummary.highOrCritical, 2)
  assert.equal(all.assetSummary.linkedFindings, 22)
  assert.deepEqual(view([...rows].reverse()).serviceRollups, all.serviceRollups)
  const api = all.serviceRollups.find((s) => s.id === "API")
  assert.equal(api?.owner, "Team A, Team B")
  for (const [serviceGroup, ids, findings] of [
    ["", ["web", "app"], 10],
    ["API", ["foo", "db"], 5],
    ["API Gateway", ["bar"], 7],
  ] as const) {
    const filtered = assetInventoryView(rows, {
      ...defaultAssetFilters,
      serviceGroup,
    })
    assert.deepEqual(
      filtered.assets.map((row) => row.id),
      ids,
    )
    assert.equal(filtered.assetSummary.total, ids.length)
    assert.equal(filtered.assetSummary.linkedFindings, findings)
    assert.equal(filtered.serviceRollups[0]?.findings, findings)
    assert.equal(filtered.serviceRollups.length, 1)
    assert.equal(filtered.assetRecordsTotal, 5)
    assert.equal(filtered.hasAssetFilters, true)
  }
  assert.equal(
    filterAssets(rows, { ...defaultAssetFilters, service: "api" }).length,
    3,
  )
  const collision = [
    ...rows,
    asset({ id: "literal", business_service: "Unassigned service" }),
  ]
  assert.equal(view(collision).serviceRollups.length, 4)
  assert.deepEqual(
    filterAssets(collision, { ...defaultAssetFilters, serviceGroup: "" }).map(
      (r) => r.id,
    ),
    ["web", "app"],
  )
})

test("a missing finding priority is distinct from an empty list", () => {
  const unknown = {} as FindingPublic
  assert.equal(selectedHighestPriority([]), "No findings")
  assert.equal(selectedHighestPriority([unknown]), "Priority unavailable")
  assert.equal(
    selectedHighestPriority([unknown, { priority: "high" } as FindingPublic]),
    "High",
  )
})

test("unreported counts cannot imply an empty asset, group or inventory", () => {
  const unknown = asset({ finding_count: undefined })
  const zero = asset({ finding_count: 0 })
  const rows = [unknown, zero]
  const view = assetInventoryView(rows, defaultAssetFilters)
  assert.equal(view.assetSummary.linkedFindings, null)
  assert.equal(view.serviceRollups[0]?.findings, null)
  assert.deepEqual(
    filterAssets(rows, { ...defaultAssetFilters, findings: "none" }),
    [zero],
  )
  assert.deepEqual(
    filterAssets(rows, { ...defaultAssetFilters, findings: "linked" }),
    [],
  )
})
