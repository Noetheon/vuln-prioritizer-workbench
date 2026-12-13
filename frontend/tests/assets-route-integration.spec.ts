import { expect, test } from "@playwright/test"

import {
  selectRadixOptionByLabel,
  validAssetContextCsv,
} from "./workbench-e2e-helpers"
import {
  mockAsset,
  mockFinding,
  mockProject,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

test("assets route uses inventory table with drawer modes", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    assets: [mockAsset],
    findings: [mockFinding],
    projects: [mockProject],
  })

  await page.setViewportSize({ width: 1366, height: 820 })
  await page.goto("/assets")
  await expect(
    page.getByRole("heading", { level: 2, name: "Asset register" }),
  ).toBeVisible()
  const assetsTable = page.getByRole("table", { name: "Assets table" })
  await expect(assetsTable).toContainText("build-host-1")
  await expect(
    assetsTable.locator("tbody tr").first().getByRole("button").last(),
  ).toBeInViewport({ ratio: 1 })
  await expect(
    assetsTable.getByRole("button", {
      name: "View details for build-host-1, target host:build-host-1",
    }),
  ).toBeVisible()
  await expect(
    assetsTable.getByRole("button", {
      exact: true,
      name: "build-host-1build-host-1",
    }),
  ).toHaveCount(0)
  await expect(
    page.getByRole("form", { name: "Create Asset form fields" }),
  ).toHaveCount(0)
  await expect(
    page.getByRole("form", { name: "Import Asset Context form fields" }),
  ).toHaveCount(0)

  await page.getByRole("button", { name: "Add asset" }).click()
  const createDrawer = page.getByRole("dialog", { name: "Add asset" })
  await expect(createDrawer).toBeVisible()
  await createDrawer.getByRole("button", { name: "Create Asset" }).click()
  await expect(page.getByText("Asset key is required.")).toBeVisible()
  await createDrawer.getByLabel("Asset key").fill("api-host-1")
  await createDrawer.getByLabel("Asset name").fill("api-host-1")
  await createDrawer.getByLabel("Owner").fill("team-api")
  await createDrawer.getByLabel("Business service").fill("api")
  await createDrawer.getByLabel("Target ref").fill("host:api-host-1")
  await selectRadixOptionByLabel(page, createDrawer, "Criticality", "High")
  await selectRadixOptionByLabel(page, createDrawer, "Environment", "Staging")
  await selectRadixOptionByLabel(page, createDrawer, "Exposure", "Internal")
  await createDrawer.getByRole("button", { name: "Create Asset" }).click()
  await expect(page.getByText("Asset api-host-1 created.")).toBeVisible()
  await page.getByRole("button", { name: "Close" }).click()
  await expect(assetsTable).toContainText("api-host-1")

  const buildHostRow = assetsTable.locator("tbody tr").filter({
    hasText: "build-host-1",
  })
  await buildHostRow.getByRole("button", { name: "View" }).click()
  const detailDrawer = page.getByRole("dialog", { name: "build-host-1" })
  await expect(detailDrawer).toContainText("Asset detail")
  await expect(detailDrawer).toContainText("Internet Facing")
  await detailDrawer.getByRole("button", { name: "Findings" }).click()
  const findingsDrawer = page.getByRole("dialog", {
    name: /Linked findings for build-host-1/,
  })
  await expect(
    findingsDrawer.getByRole("table", { name: "Asset findings table" }),
  ).toContainText("CVE-2024-3094")
  await expect(
    findingsDrawer.getByRole("link", { name: "Open findings" }),
  ).toHaveAttribute("href", /\/triage\?.*assetId=asset-1/)
  await page.getByRole("button", { name: "Close" }).click()

  await buildHostRow.getByRole("button", { name: "Edit" }).click()
  const editDrawer = page.getByRole("dialog", { name: "Edit build-host-1" })
  await expect(editDrawer).toBeVisible()
  await editDrawer.getByLabel("Edit owner").fill("team-platform-updated")
  await editDrawer.getByRole("button", { name: "Save Asset" }).click()
  await expect(page.getByText("Asset build-host-1 updated.")).toBeVisible()
  await page.getByRole("button", { name: "Close" }).click()
  await expect(assetsTable).toContainText("team-platform-updated")

  await page.getByRole("button", { name: "Import assets" }).click()
  const importDrawer = page.getByRole("dialog", { name: "Import assets" })
  await importDrawer.getByLabel("Asset context CSV").setInputFiles({
    buffer: validAssetContextCsv,
    mimeType: "text/csv",
    name: "assets.csv",
  })
  await importDrawer.getByRole("button", { name: "Upload context" }).click()
  await expect(
    page.getByText("Imported 1 asset. 0 findings need recalculation."),
  ).toBeVisible()
  await expect(assetsTable).toContainText("imported-host-1")

  await buildHostRow.getByRole("button", { name: "Recalculate" }).click()
  await expect(
    page.getByText("Recalculated 1 finding for build-host-1."),
  ).toBeVisible()
  await expect(buildHostRow).toContainText("Current")
})

test("assets drawer remains usable on mobile", async ({ page }) => {
  await routeWorkbenchShell(page, {
    assets: [mockAsset],
    findings: [mockFinding],
    projects: [mockProject],
  })
  await page.setViewportSize({ height: 844, width: 390 })
  await page.goto("/assets")

  await expect(page.getByRole("table", { name: "Assets table" })).toBeHidden()
  const assetsCards = page.getByRole("region", { name: "Assets table cards" })
  await expect(assetsCards).toBeVisible()
  const search = await page
    .getByLabel("Asset search", { exact: true })
    .boundingBox()
  const exposure = await page.getByLabel("Asset exposure filter").boundingBox()
  if (!search || !exposure) throw new Error("Missing asset filters")
  expect(exposure.y - search.y - search.height).toBeLessThan(64)
  await assetsCards
    .getByRole("article")
    .filter({ hasText: "build-host-1" })
    .getByRole("button", { name: "View" })
    .click()

  await expect(page.getByRole("dialog", { name: "build-host-1" })).toBeVisible()
  const overflow = await page.evaluate(
    () =>
      document.documentElement.scrollWidth -
      document.documentElement.clientWidth,
  )
  expect(overflow).toBeLessThanOrEqual(1)
})

test("inventory controls retain group membership and reset without hidden filters", async ({
  page,
}) => {
  const assets = ["API", "API Gateway", "API", null, null].map(
    (business_service, i) => ({
      ...mockAsset,
      id: "asset-" + i,
      name: "host-" + i,
      asset_key: "key-" + i,
      business_service,
      owner: i === 0 ? "Team A" : "Team B",
    }),
  )
  await routeWorkbenchShell(page, { assets, projects: [mockProject] })
  await page.goto("/assets")
  const table = page.getByRole("table", { name: "Assets table" })
  const rows = table.locator("tbody tr")
  await expect(rows).toHaveCount(5)
  await page.getByRole("button", { name: "By service" }).click()
  await page
    .getByRole("button", { name: "Filter by service API", exact: true })
    .press("Enter")
  await expect(rows).toHaveCount(2)
  await expect(table).toContainText("host-0")
  await expect(table).toContainText("host-2")
  await page.getByRole("button", { name: "More filters" }).click()
  await page.getByLabel("Asset owner filter").fill("Team A")
  await page.getByLabel("Asset owner filter").press("Escape")
  await expect(page.getByRole("button", { name: "More filters" })).toBeFocused()
  await expect(rows).toHaveCount(1)
  await page.getByRole("button", { name: /Remove Owner/ }).click()
  await expect(rows).toHaveCount(2)
  await page.getByRole("button", { name: "Reset asset filters" }).click()
  await expect(rows).toHaveCount(5)
  await page.getByRole("button", { name: "By service" }).click()
  await page
    .getByRole("button", { name: "Filter assets without a service" })
    .click()
  await expect(rows).toHaveCount(2)
  await expect(table).toContainText("host-3")
  await expect(table).toContainText("host-4")
  for (const width of [375, 768, 900, 901, 1024, 1280, 1920]) {
    await page.setViewportSize({ width, height: 800 })
    const bar = page.getByRole("region", { name: "Filters", exact: true })
    expect(
      await bar.evaluate((el) => el.scrollWidth - el.clientWidth),
    ).toBeLessThanOrEqual(1)
  }
})

test("counts stay stable and failed requests never masquerade as empty findings", async ({
  page,
}) => {
  const second = {
    ...mockAsset,
    id: "asset-2",
    asset_key: "api",
    name: "api",
    finding_count: 2,
  }
  await routeWorkbenchShell(page, {
    assets: [{ ...mockAsset, finding_count: 1 }, second],
    projects: [mockProject],
    findings: [mockFinding],
  })
  let failed = false
  await page.route("**/api/v1/projects/*/findings/?*", async (route) => {
    const url = new URL(route.request().url())
    if (url.searchParams.get("asset_id") === "asset-2") {
      if (!failed) {
        failed = true
        await route.fulfill({
          status: 503,
          json: { detail: "Test unavailable" },
        })
      } else {
        await route.fulfill({ json: { data: [], count: 0 } })
      }
    } else await route.fallback()
  })
  await page.goto("/assets")
  const table = page.getByRole("table", { name: "Assets table" })
  const first = table.getByRole("button", {
    name: /Open linked findings for build-host-1/,
  })
  await expect(first).toHaveText("1")
  await table
    .getByRole("button", { name: /Open linked findings for api/ })
    .click()
  const drawer = page.getByRole("dialog")
  await expect(drawer).toContainText("Asset findings unavailable")
  await expect(drawer).not.toContainText("No findings for")
  await drawer
    .getByRole("button", { name: "Refresh inventory and findings" })
    .click()
  await expect(drawer).toContainText("Inventory count differs")
  await expect(drawer).not.toContainText("No findings for")
  await page.keyboard.press("Escape")
  await expect(first).toHaveText("1")
  await first.click()
  await expect(drawer).toContainText(mockFinding.cve_id)
})

test("inventory read failure offers refresh without zero totals or import advice", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    assets: [mockAsset],
    projects: [mockProject],
  })
  let offline = true
  await page.route("**/api/v1/projects/*/assets/?*", (route) =>
    offline
      ? route.fulfill({ status: 503, json: { detail: "Test unavailable" } })
      : route.fallback(),
  )
  await page.goto("/assets")
  await expect(page.getByText("Could not load inventory")).toBeVisible()
  await expect(page.getByText("No asset context yet")).toHaveCount(0)
  await expect(page.getByText("0 of 0 assets")).toHaveCount(0)
  offline = false
  await page.getByRole("button", { name: "Refresh assets" }).click()
  await expect(page.getByRole("table", { name: "Assets table" })).toContainText(
    mockAsset.name,
  )
  await expect(page.getByText("Could not load inventory")).toHaveCount(0)
})

test("narrow service cards pair values with labels and support keyboard drill-down", async ({
  page,
}) => {
  const longName = "payments-" + "gateway".repeat(12)
  await routeWorkbenchShell(page, {
    assets: [
      {
        ...mockAsset,
        business_service: longName,
        owner: "Team A",
        finding_count: 7,
      },
      {
        ...mockAsset,
        id: "missing",
        name: "unassigned",
        business_service: null,
        finding_count: 2,
      },
    ],
    projects: [mockProject],
  })
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto("/assets")
  await page.getByRole("button", { name: "By service" }).press("Enter")
  const groups = page.getByRole("region", { name: "Assets by service cards" })
  await expect(page.getByText(/Sorted by high or critical assets/)).toHaveCount(
    0,
  )
  const card = groups.getByRole("article").filter({ hasText: longName })
  for (const label of [
    "Owners",
    "Exposure",
    "High or critical assets",
    "Linked findings",
    "Team A",
  ]) {
    await expect(card.getByText(label, { exact: true })).toBeVisible()
  }
  await expect(
    groups.getByRole("button", { name: "Filter assets without a service" }),
  ).toHaveCount(1)
  const service = card.getByRole("button", {
    name: "Filter by service " + longName,
    exact: true,
  })
  await service.focus()
  await expect(service).toBeFocused()
  expect(
    await card.evaluate((el) => el.scrollWidth - el.clientWidth),
  ).toBeLessThanOrEqual(1)
  await service.press("Enter")
  await expect(page.getByText("1 of 2 assets", { exact: true })).toBeVisible()
  await expect(
    page.getByText("Linked findings 7", { exact: true }),
  ).toBeVisible()
})

test("asset filters keep search and exposure together without stranding Reset", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    assets: [mockAsset],
    findings: [mockFinding],
    projects: [mockProject],
  })
  await page.goto("/assets")
  const bar = page.locator(".assets-filter-bar")
  await expect(bar).toBeVisible()
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  for (const width of [
    320, 390, 639, 640, 641, 714, 840, 879, 880, 900, 1024, 1280, 1366, 1440,
    2560,
  ]) {
    await page.setViewportSize({ width, height: 900 })
    await page.evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(resolve)),
        ),
    )
    const { bottom, overflow } = await bar.evaluate((element) => {
      const controls = Array.from(
        element.querySelectorAll('input,button,[role="combobox"]'),
      ).filter((c) => c.clientWidth > 0)
      return {
        bottom: controls.map((c) =>
          Math.round(
            (c.closest(".asset-switch") ?? c).getBoundingClientRect().bottom,
          ),
        ),
        overflow: Math.max(
          element.scrollWidth - element.clientWidth,
          ...Array.from(element.querySelectorAll(".asset-switch")).map(
            (control) => control.scrollWidth - control.clientWidth,
          ),
        ),
      }
    })
    expect(overflow, String(width)).toBeLessThanOrEqual(1)
    expect(bottom, String(width)).toHaveLength(6)
    expect(Math.abs(bottom[0] - bottom[1]), String(width)).toBeLessThanOrEqual(
      1,
    )
    const tools = bottom.slice(2)
    expect(
      Math.max(...tools) - Math.min(...tools),
      String(width),
    ).toBeLessThanOrEqual(1)
    if (width >= 880)
      expect(
        Math.max(...bottom) - Math.min(...bottom),
        String(width),
      ).toBeLessThanOrEqual(1)
    else expect(tools[0], String(width)).toBeGreaterThan(bottom[0])
  }
})
