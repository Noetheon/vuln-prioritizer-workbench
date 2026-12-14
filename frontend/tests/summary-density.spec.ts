import { expect, type Page, test } from "@playwright/test"
import {
  mockAsset,
  mockFinding,
  mockProject,
  mockWaiver,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

const data = {
  projects: [mockProject],
  findings: [
    mockFinding,
    {
      ...mockFinding,
      id: "other",
      cve_id: "CVE-2024-1001",
      priority: "high" as const,
    },
  ],
  assets: [mockAsset],
  waivers: [mockWaiver],
}

function layout(page: Page, name: "Full" | "Compact") {
  return page
    .getByRole("group", { name: "Summary layout" })
    .getByRole("button", { name, exact: true })
}

test("summary switch preserves the selected project, sort and reversible KPI filters", async ({
  page,
}) => {
  await routeWorkbenchShell(page, data)
  await page.goto(`/triage?projectId=${mockProject.id}`)
  await expect(layout(page, "Full")).toHaveAttribute("aria-pressed", "true")
  // Fading both foreground and background loses contrast during OS theme changes.
  for (const mode of ["Full", "Compact"] as const) {
    await expect(layout(page, mode)).not.toHaveCSS(
      "transition-property",
      /(^|,\s*)(all|color|background-color)(,|$)/,
    )
  }
  const table = page.getByRole("table", { name: "Findings remediation queue" })
  const priorityBadge = table.locator("tbody .vpw-badge").first()
  await expect(priorityBadge).toBeVisible()
  await expect(priorityBadge).not.toHaveCSS(
    "transition-property",
    /(^|,\s*)(all|color|background-color)(,|$)/,
  )
  const filter = page.getByRole("button", { name: "Filter by High 1" })
  await filter.press("Enter")
  await expect(filter).toHaveAttribute("aria-pressed", "true")
  await table.getByRole("button", { name: "Sort by Component" }).click()
  await expect(table.locator("th[aria-sort]")).toHaveText("Component")
  const url = page.url()
  await layout(page, "Compact").press("Space")
  await expect(layout(page, "Compact")).toHaveAttribute("aria-pressed", "true")
  await expect(page).toHaveURL(url)
  await expect(table.locator("th[aria-sort]")).toHaveText("Component")
  await expect(filter).toHaveAttribute("aria-pressed", "true")
  await expect(table.locator("tbody tr")).toHaveCount(1)
  await filter.click()
  await expect(filter).toHaveAttribute("aria-pressed", "false")
  await expect(table.locator("tbody tr")).toHaveCount(2)
  await page
    .getByRole("navigation", { name: "Workbench navigation" })
    .getByRole("link", { name: "Projects", exact: true })
    .click()
  await expect(
    page.getByRole("heading", { name: "Projects directory" }),
  ).toBeVisible()
  await expect(layout(page, "Compact")).toHaveAttribute("aria-pressed", "true")
  await page.reload()
  await expect(layout(page, "Compact")).toHaveAttribute("aria-pressed", "true")
  await expect(
    page.getByRole("combobox", { name: "Project", exact: true }),
  ).toContainText(mockProject.name)
  await layout(page, "Full").click()
  await page.reload()
  await expect(layout(page, "Full")).toHaveAttribute("aria-pressed", "true")
})

test("zero-count shortcuts stay inactive while other metrics remain usable", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    ...data,
    waivers: [
      {
        ...mockWaiver,
        days_remaining: 45,
        approval_ref: null,
        ticket_url: null,
      },
    ],
  })
  await page.goto(`/risk-acceptance?projectId=${mockProject.id}`)
  const missing = page.getByRole("button", { name: /Missing reference · 1/ })
  await expect(missing).toBeEnabled()
  await missing.press("Enter")
  for (const mode of ["Compact", "Full"] as const) {
    await layout(page, mode).click()
    await expect(missing).toHaveAttribute("aria-pressed", "true")
    for (const name of ["Review due · 0", "Expiring in 30 days · 0"]) {
      const shortcut = page.getByRole("button", { name })
      await expect(shortcut).toBeDisabled()
      await expect(shortcut.locator(".vpw-metric-indicator")).toHaveCount(0)
    }
  }
  await missing.press("Space")
  await expect(missing).toHaveAttribute("aria-pressed", "false")
})

test("blocked storage keeps the in-memory preference, and editors have no inert toggle", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "localStorage", {
      get() {
        throw new DOMException("Disabled", "SecurityError")
      },
    })
  })
  await routeWorkbenchShell(page, data)
  await page.goto("/assets")
  await layout(page, "Compact").click()
  const nav = page.getByRole("navigation", { name: "Workbench navigation" })
  await nav.getByRole("link", { name: "Priority Policy" }).click()
  await expect(
    page.getByRole("heading", { name: "Priority Policy", level: 1 }),
  ).toBeVisible()
  await expect(layout(page, "Compact")).toBeHidden()
  await nav.getByRole("link", { name: "Triage" }).click()
  await expect(layout(page, "Compact")).toHaveAttribute("aria-pressed", "true")
})

test("both tabs follow a layout change without reloading or touching filters", async ({
  page,
  context,
}) => {
  const peer = await context.newPage()
  for (const tab of [page, peer]) await routeWorkbenchShell(tab, data)
  await page.goto("/projects")
  await peer.goto("/triage?priority=critical")
  await expect(layout(peer, "Full")).toBeVisible()
  const url = peer.url()
  await layout(page, "Compact").click()
  await expect(layout(peer, "Compact")).toHaveAttribute("aria-pressed", "true")
  await expect(peer).toHaveURL(url)
  await layout(peer, "Full").click()
  await expect(layout(page, "Full")).toHaveAttribute("aria-pressed", "true")
  await peer.close()
})

for (const path of [
  "/",
  "/triage",
  "/assets",
  "/risk-acceptance",
  "/projects",
  "/imports",
  "/evidence",
  "/data-sources",
  "/settings",
]) {
  test(`${path} has one summary and keeps its facts in both layouts`, async ({
    page,
  }) => {
    await routeWorkbenchShell(page, data)
    await page.setViewportSize({ width: 2560, height: 1289 })
    await page.goto(`${path}?projectId=${mockProject.id}`)
    const panel = page.locator(".vpw-summary")
    const metrics = panel.locator(".vpw-compact-metric")
    await expect(metrics.first()).toBeVisible()
    await expect(panel).toHaveCount(1)
    await expect(page.locator("main > header h1 + p")).toHaveCount(0)
    await expect(page.locator("main")).not.toContainText(
      /available in the local workbench|prioritized findings? for /i,
    )
    if (path === "/")
      await expect(
        page.locator('section[aria-label="Dashboard metrics"]'),
      ).toHaveCount(1)
    await expect(panel.locator(".vpw-command-panel__header")).toHaveCSS(
      "border-bottom-style",
      "solid",
    )
    const fullHeight = await panel.evaluate((el) => el.clientHeight)
    const facts = await metrics.allTextContents()
    await layout(page, "Compact").click()
    await expect(layout(page, "Compact")).toHaveAttribute(
      "aria-pressed",
      "true",
    )
    expect(await panel.evaluate((el) => el.clientHeight)).toBeLessThan(
      fullHeight,
    )
    expect(await metrics.allTextContents()).toEqual(facts)
    for (const width of [1440, 1024, 714, 390, 320]) {
      await page.setViewportSize({ width, height: 844 })
      for (const density of ["Full", "Compact"] as const) {
        await layout(page, density).click()
        await expect(layout(page, density)).toHaveAttribute(
          "aria-pressed",
          "true",
        )
        const overflow = await page
          .locator(
            "main > header, .vpw-shell-header, .vpw-summary, .vpw-summary button, .vpw-summary .vpw-compact-metric, .vpw-summary strong, .vpw-summary .vpw-label",
          )
          .evaluateAll((els) =>
            els
              .filter(
                (el) =>
                  el.clientWidth > 0 && el.scrollWidth - el.clientWidth > 2,
              )
              .map((el) => el.className),
          )
        expect(overflow, `${width} ${density}`).toEqual([])
        const splitWords = await page
          .locator("main > header h1")
          .evaluate((title) => {
            const text = title.firstChild
            if (!(text instanceof Text)) throw new Error("Missing page title")
            const range = document.createRange()
            return Array.from(text.data.matchAll(/\S+/g))
              .filter(({ index, 0: word }) => {
                range.setStart(text, index)
                range.setEnd(text, index + word.length)
                return range.getClientRects().length > 1
              })
              .map(([word]) => word)
          })
        expect(splitWords, `${path} at ${width} in ${density}`).toEqual([])
        expect(await metrics.allTextContents()).toEqual(facts)
      }
    }
  })
}

test("Overview keeps four actions together or in two balanced rows", async ({
  page,
}) => {
  await routeWorkbenchShell(page, { ...data, demoWorkspaceEnabled: true })
  await page.goto(`/?projectId=${mockProject.id}`)
  const actions = page.locator(
    ".vpw-summary .vpw-command-panel__actions > .vpw-button",
  )
  await expect(actions).toHaveCount(4)
  for (const width of [390, 640, 660, 714, 720, 768, 1280]) {
    await page.setViewportSize({ width, height: 844 })
    for (const mode of ["Full", "Compact"] as const) {
      await layout(page, mode).click()
      const rows = await actions.evaluateAll((buttons) =>
        buttons.map((button) => Math.round(button.getBoundingClientRect().top)),
      )
      expect(rows[0], `${width} ${mode} first pair`).toBe(rows[1])
      expect(rows[2], `${width} ${mode} second pair`).toBe(rows[3])
      if (width >= 660) expect(rows[0]).toBe(rows[3])
      else expect(rows[0]).toBeLessThan(rows[3])
    }
  }
})
