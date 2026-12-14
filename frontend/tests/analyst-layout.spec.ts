import { expect, test } from "@playwright/test"
import {
  mockAsset,
  mockFinding,
  mockProject,
  mockWaiver,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

test("inventory exposes the active scope and fits the first phone card", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    assets: [
      { ...mockAsset, criticality: "high" },
      {
        ...mockAsset,
        asset_key: "internal",
        name: "internal",
        exposure: "internal",
        criticality: "medium",
        id: "asset-2",
      },
    ],
  })
  await page.setViewportSize({ width: 2048, height: 1032 })
  await page.goto("/assets")
  await expect(page.getByLabel("Asset owner filter")).toBeVisible()
  const table = page.getByRole("table", { name: "Assets table" })
  const high = table.getByText("High", { exact: true })
  await expect(high).toBeVisible()
  const tones = await table
    .locator(".vpw-semantic-badge--risk")
    .evaluateAll((els) => els.map((el) => getComputedStyle(el).backgroundColor))
  expect(new Set(tones).size).toBe(2)
  const exposure = page.getByRole("button", {
    name: "Internet-facing 1",
    exact: true,
  })
  await expect(exposure).toHaveAttribute("aria-pressed", "false")
  await exposure.press("Space")
  await expect(exposure).toHaveAttribute("aria-pressed", "true")
  await expect(table.locator("tbody tr")).toHaveCount(1)
  await page.getByRole("button", { name: "Reset asset filters" }).click()
  await expect(exposure).toHaveAttribute("aria-pressed", "false")
  await expect(table.locator("tbody tr")).toHaveCount(2)
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByLabel("Asset owner filter")).toBeHidden()
  const row = page.getByRole("article").first()
  await expect(
    row.getByRole("button", { name: /Open linked findings/ }),
  ).toBeInViewport()
  await expect(
    row.getByText("Internet Facing", { exact: true }),
  ).toBeInViewport()
})

test("mobile triage keeps the filtered result above the fold", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    findings: [{ ...mockFinding, priority: "high" }],
  })
  await page.goto("/triage")
  const finding = page
    .getByRole("article")
    .getByText(mockFinding.cve_id, { exact: true })
  await expect(finding).toBeInViewport()
  await page.getByRole("button", { name: "Filter by High 1" }).click()
  await expect(page).toHaveURL(/priority=high/)
  await expect(finding).toBeInViewport()
  await page.getByRole("button", { name: /^Filters/ }).click()
  await expect(page.getByRole("combobox", { name: "Priority" })).toContainText(
    "High",
  )
  await page.getByRole("button", { name: "Reset", exact: true }).click()
  await expect(page).not.toHaveURL(/priority=high/)
})

test("a missing reference shortcut respects tickets and the normal evidence filter", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    waivers: [
      mockWaiver,
      {
        ...mockWaiver,
        id: "ticket",
        approval_ref: null,
        ticket_url: "https://example.org/t/1",
      },
      {
        ...mockWaiver,
        id: "missing",
        approval_ref: null,
        reason: "Pending documentation",
      },
    ],
  })
  await page.goto("/risk-acceptance")
  const shortcut = page.getByRole("button", {
    name: "Missing reference · 1 decision without approval reference or ticket",
  })
  await shortcut.press("Enter")
  await expect(shortcut).toHaveAttribute("aria-pressed", "true")
  await expect(page.getByRole("table").first().locator("tbody tr")).toHaveCount(
    1,
  )
  await expect(page.getByRole("table").first()).toContainText(
    "Pending documentation",
  )
  await page
    .getByRole("button", { name: "Reset risk acceptance filters" })
    .click()
  await expect(shortcut).toHaveAttribute("aria-pressed", "false")
  await expect(page.getByRole("table").first().locator("tbody tr")).toHaveCount(
    3,
  )
})

test("the import target stays unambiguous when project names share a prefix", async ({
  page,
}) => {
  const projects = ["East", "West"].map((region) => ({
    ...mockProject,
    id: region.toLowerCase(),
    name: `Workbench — Shared Services / Production / ${region}`,
  }))
  await routeWorkbenchShell(page, { projects })
  for (const project of projects) {
    await page.goto(`/imports?projectId=${project.id}`)
    const target = page
      .locator(".imports-page-shell")
      .getByText(project.name, { exact: true })
    await expect(target).toBeInViewport()
    expect(
      await target.evaluate((node) => node.scrollWidth <= node.clientWidth),
    ).toBe(true)
    await expect(
      page.getByRole("link", { name: "New import" }),
    ).toHaveAttribute("href", `/imports/new?projectId=${project.id}`)
  }
})

test("compact decision filters expose the count, reset and the first result", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    waivers: [{ ...mockWaiver, approval_ref: null, ticket_url: null }],
  })
  await page.goto("/risk-acceptance")
  const toggle = page.getByRole("button", { name: /^Filters/ })
  const view = page.getByRole("combobox", { name: "Risk acceptance view" })
  await expect(toggle).toHaveAttribute("aria-expanded", "false")
  await expect(
    page.getByRole("heading", { name: "Decision register" }),
  ).toBeInViewport()
  await page.getByRole("button", { name: /without approval reference/ }).click()
  await expect(toggle).toHaveText("Filters (1)")
  await toggle.click()
  await expect(view).toBeVisible()
  await page
    .getByRole("button", { name: "Reset risk acceptance filters" })
    .click()
  await expect(toggle).toHaveText("Filters")
  await toggle.click()
  await expect(view).toBeHidden()
})
