import { expect, type Page, test } from "@playwright/test"
import { openWorkbench } from "./workbench-runtime-helpers"
import { evidenceScreenshotPath } from "./evidence-paths"
import {
  mockFinding,
  mockProject,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

async function expectNoPageOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    bodyScrollWidth: document.body.scrollWidth,
    viewportWidth: document.documentElement.clientWidth,
    rootScrollHeight: document.documentElement.scrollHeight,
    viewportHeight: document.documentElement.clientHeight,
  }))

  expect(dimensions.bodyScrollWidth).toBeLessThanOrEqual(
    dimensions.viewportWidth + 1,
  )
  // The page content should be the only vertical scroll area, even when
  // screen-reader labels in rows sit below the fold.
  expect(dimensions.rootScrollHeight).toBeLessThanOrEqual(
    dimensions.viewportHeight + 1,
  )
}

async function expectNoGlobalStatusStrip(page: Page) {
  await expect(page.getByLabel("Workbench status summary")).toHaveCount(0)
}

async function expectNoHiddenTableClipping(page: Page) {
  const clippedElements = await page.evaluate(() =>
    Array.from(
      document.querySelectorAll<HTMLElement>(
        ".vpw-table-container, td.vpw-table-cell",
      ),
    )
      .map((element) => {
        const style = window.getComputedStyle(element)
        const text = (element.textContent ?? "").replace(/\s+/g, " ").trim()
        const intentionallyTruncated =
          element.classList.contains("truncate") ||
          element.className.includes("line-clamp") ||
          element.querySelector(".truncate, .line-clamp-1, .line-clamp-2") !==
            null
        return {
          className: element.className.toString(),
          hiddenClip:
            !intentionallyTruncated &&
            element.scrollWidth > element.clientWidth + 2 &&
            ["clip", "hidden"].includes(style.overflowX),
          overflowX: style.overflowX,
          preview: text.slice(0, 96),
          scrollWidth: element.scrollWidth,
          clientWidth: element.clientWidth,
        }
      })
      .filter((candidate) => candidate.hiddenClip),
  )

  expect(clippedElements).toEqual([])
}

async function expectWqhdContainerBehavior(
  page: Page,
  viewport: { width: number; height: number },
) {
  const metrics = await page
    .locator(
      'section[aria-label="Workbench page content"] > .vpw-page-container',
    )
    .first()
    .evaluate((container) => {
      const rect = container.getBoundingClientRect()
      return {
        cssMaxWidth: getComputedStyle(container).maxWidth,
        width: rect.width,
      }
    })

  expect(metrics.cssMaxWidth).toBe("2400px")
  expect(metrics.width).toBeLessThanOrEqual(2402)
  if (viewport.width >= 2560) {
    expect(metrics.width).toBeGreaterThanOrEqual(2300)
  }
}

async function expectFindingsTableScrollContainment(
  page: Page,
  viewport: { width: number; height: number },
) {
  const scrollRegion = page.getByRole("region", {
    name: "Findings table scroll region",
  })
  await expect(scrollRegion).toBeVisible()
  await expect(
    page.getByRole("table", { name: "Findings remediation queue" }),
  ).toBeVisible()

  const metrics = await scrollRegion.evaluate((region) => {
    const table = region.querySelector("table")
    const documentElement = document.documentElement
    const style = window.getComputedStyle(region)
    const tableStyle = table ? window.getComputedStyle(table) : null
    region.scrollLeft = region.scrollWidth
    return {
      bodyScrollWidth: document.body.scrollWidth,
      computedTableMinWidth: tableStyle?.minWidth ?? "",
      computedTableWidth: tableStyle?.width ?? "",
      documentScrollWidth: documentElement.scrollWidth,
      overflowX: style.overflowX,
      regionClientWidth: region.clientWidth,
      regionScrollLeft: region.scrollLeft,
      regionScrollWidth: region.scrollWidth,
      tableScrollWidth: table?.scrollWidth ?? 0,
      viewportWidth: documentElement.clientWidth,
    }
  })

  expect(metrics.bodyScrollWidth).toBeLessThanOrEqual(metrics.viewportWidth + 1)
  expect(metrics.documentScrollWidth).toBeLessThanOrEqual(
    metrics.viewportWidth + 1,
  )
  expect(["auto", "scroll"]).toContain(metrics.overflowX)
  expect(metrics.regionClientWidth).toBeLessThanOrEqual(
    metrics.viewportWidth + 1,
  )
  expect(metrics.tableScrollWidth, JSON.stringify(metrics)).toBeLessThanOrEqual(
    metrics.regionClientWidth + 2,
  )
  expect(
    metrics.regionScrollWidth,
    JSON.stringify(metrics),
  ).toBeLessThanOrEqual(metrics.regionClientWidth + 2)
  expect(metrics.regionScrollLeft, JSON.stringify(metrics)).toBeLessThanOrEqual(
    1,
  )

  await page.screenshot({
    fullPage: true,
    path: evidenceScreenshotPath(
      "ui-productization",
      "screenshots",
      `vpw-aud-201-findings-${viewport.width}.png`,
    ),
  })
  await page.screenshot({
    fullPage: true,
    path: evidenceScreenshotPath(
      "ui-productization",
      "screenshots",
      `vpw-aud-204-findings-table-scroll-${viewport.width}.png`,
    ),
  })
}

async function expectFindingsMobileCards(page: Page) {
  const cardsRegion = page.getByRole("region", {
    name: "Findings remediation cards",
  })
  await expect(cardsRegion).toBeVisible()
  await expect(
    page.getByRole("table", { name: "Findings remediation queue" }),
  ).toBeHidden()

  const metrics = await page
    .locator('[data-testid="findings-mobile-cards"]')
    .evaluate((region) => {
      const cards = Array.from(
        region.querySelectorAll('[data-testid="findings-mobile-card"]'),
      )
      const documentElement = document.documentElement
      return {
        bodyScrollWidth: document.body.scrollWidth,
        cardCount: cards.length,
        cardsFit: cards.every((card) => {
          const rect = card.getBoundingClientRect()
          return rect.left >= 0 && rect.right <= documentElement.clientWidth
        }),
        documentScrollWidth: documentElement.scrollWidth,
        viewportWidth: documentElement.clientWidth,
      }
    })

  expect(metrics.cardCount).toBeGreaterThan(0)
  expect(metrics.cardsFit).toBe(true)
  expect(metrics.bodyScrollWidth).toBeLessThanOrEqual(metrics.viewportWidth + 1)
  expect(metrics.documentScrollWidth).toBeLessThanOrEqual(
    metrics.viewportWidth + 1,
  )

  const card = page.getByRole("article", {
    name: new RegExp(`Finding ${mockFinding.cve_id}`),
  })
  await expect(card).toContainText("xz")
  await expect(card).toContainText("payments / build-host-1")
  await expect(card).toContainText("Owner")
  await expect(card).toContainText("platform")
  await expect(card).toContainText("Status")
  await expect(
    card.getByRole("link", { name: mockFinding.cve_id, exact: true }),
  ).toHaveAccessibleDescription(
    /CISA KEV, EPSS 92%, and CVSS 10.0.*remediation work is open/,
  )
  await expect(card).not.toContainText("remediation work is open")
  await expect(card).toContainText("EPSS")
  await expect(card).toContainText("CVSS")

  await page
    .getByRole("button", {
      name: new RegExp(`Quick view ${mockFinding.cve_id}`),
    })
    .click()
  const drawer = page.getByRole("dialog", {
    name: new RegExp(mockFinding.cve_id),
  })
  await expect(drawer).toBeVisible()
  await expect
    .poll(async () =>
      drawer.evaluate((element) => {
        const rect = element.getBoundingClientRect()
        const viewportWidth = document.documentElement.clientWidth
        return rect.left >= 0 && rect.right <= viewportWidth
      }),
    )
    .toBe(true)
  const drawerMetrics = await drawer.evaluate((element) => {
    const rect = element.getBoundingClientRect()
    return {
      bodyScrollWidth: document.body.scrollWidth,
      height: rect.height,
      left: rect.left,
      right: rect.right,
      viewportHeight: window.innerHeight,
      viewportWidth: document.documentElement.clientWidth,
    }
  })
  expect(drawerMetrics.left).toBeGreaterThanOrEqual(0)
  expect(drawerMetrics.right).toBeLessThanOrEqual(drawerMetrics.viewportWidth)
  expect(drawerMetrics.height).toBeLessThanOrEqual(drawerMetrics.viewportHeight)
  expect(drawerMetrics.bodyScrollWidth).toBeLessThanOrEqual(
    drawerMetrics.viewportWidth + 1,
  )
  await expect(
    drawer.getByRole("button", { name: "Close" }).first(),
  ).toBeInViewport()
  await expect(
    drawer.getByRole("link", { name: "Open full detail" }),
  ).toBeInViewport()
  await expect(drawer).toContainText("Recommended action")
  await expect(drawer).toContainText("Open full detail")
  await expect(
    drawer.getByRole("link", { name: "Open full detail" }),
  ).toHaveAttribute("href", /\/findings\/finding-1/)
  await drawer.getByRole("button", { name: "Close" }).first().click()
  await expect(drawer).toHaveCount(0)

  await page.screenshot({
    fullPage: true,
    path: evidenceScreenshotPath(
      "ui-productization",
      "screenshots",
      "vpw-aud-201-findings-390.png",
    ),
  })
  await cardsRegion.screenshot({
    path: evidenceScreenshotPath(
      "ui-productization",
      "screenshots",
      "vpw-aud-204-findings-mobile-cards-390.png",
    ),
  })
}

const workbenchRoutes = [
  "/",
  "/projects",
  "/imports",
  "/triage",
  "/assets",
  "/risk-acceptance",
  "/evidence",
  "/data-sources",
  "/settings",
] as const

const responsiveViewports = [
  { height: 800, width: 360 },
  { height: 667, width: 375 },
  { height: 844, width: 390 },
  { height: 1024, width: 768 },
  { height: 900, width: 1440 },
  { height: 1080, width: 1920 },
  { height: 1440, width: 2560 },
] as const

test("mobile shell exposes drawer navigation without page-width overflow", async ({
  page,
}) => {
  await page.setViewportSize({ height: 844, width: 390 })
  await openWorkbench(page)
  await expectNoPageOverflow(page)

  const navButton = page.getByRole("button", { name: "Open navigation" })
  await navButton.click()
  const navDialog = page.getByRole("dialog", { name: "Vuln Prioritizer" })
  await expect(navDialog).toBeVisible()
  await expect(navDialog.locator(":focus")).toBeVisible()
  await expect(
    navDialog.getByRole("navigation", { name: "Workbench mobile navigation" }),
  ).toBeVisible()
  await expect(navDialog.getByRole("button", { name: "Close" })).toBeVisible()
  await expect
    .poll(async () =>
      navDialog.evaluate((element) => {
        const rect = element.getBoundingClientRect()
        const viewportWidth = document.documentElement.clientWidth
        return rect.left >= 0 && rect.right <= viewportWidth
      }),
    )
    .toBe(true)
  const navMetrics = await navDialog.evaluate((element) => {
    const rect = element.getBoundingClientRect()
    return {
      left: rect.left,
      right: rect.right,
      viewportWidth: document.documentElement.clientWidth,
    }
  })
  expect(navMetrics.left).toBeGreaterThanOrEqual(0)
  expect(navMetrics.right).toBeLessThanOrEqual(navMetrics.viewportWidth)

  await page.keyboard.press("Escape")
  await expect(navDialog).toHaveCount(0)
  await expect(navButton).toBeFocused()

  await navButton.click()
  await expect(navDialog).toBeVisible()
  await navDialog.getByRole("link", { name: "Evidence Center" }).click()

  await expect(page).toHaveURL(/\/evidence(?:\?.*)?$/)
  await expect(
    page.getByRole("heading", { name: "Recommended artifacts" }),
  ).toBeVisible()
  for (const tabName of [
    "Artifacts",
    "Decision Summary",
    "Manifest & Verification",
    "History",
    "Data Quality",
  ]) {
    await page.getByRole("tab", { name: tabName }).click()
    await expect(page.getByRole("tab", { name: tabName })).toHaveAttribute(
      "aria-selected",
      "true",
    )
    await expectNoPageOverflow(page)
  }
  await expectNoPageOverflow(page)
})

test("narrow tab panels and drawer bodies contain long identifiers and commands", async ({
  page,
}) => {
  const project = {
    ...mockProject,
    id: "12345678-1234-1234-1234-123456789012",
    description: "x".repeat(220),
  }
  await routeWorkbenchShell(page, { projects: [project] })
  async function checkWidths() {
    const over = await page.evaluate(() =>
      Array.from(
        document.querySelectorAll<HTMLElement>(
          '[aria-label="Workbench page content"],[aria-label="Drawer content"],[role="tabpanel"],[role="tablist"]',
        ),
      )
        .filter(
          (el) => el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 2,
        )
        .map((el) => [
          el.getAttribute("aria-label") ?? el.getAttribute("role"),
          el.scrollWidth - el.clientWidth,
        ]),
    )
    expect(over).toEqual([])
    await expectNoPageOverflow(page)
  }
  for (const width of [320, 390]) {
    await page.setViewportSize({ width, height: 844 })
    await page.goto("/projects")
    await page
      .getByRole("button", { name: `Settings for ${project.name}` })
      .click()
    const drawer = page.getByRole("dialog", { name: project.name })
    await expect(drawer.getByText(project.id, { exact: true })).toBeVisible()
    await expect(drawer.getByText("Readiness score")).toHaveCount(0)
    await expect(
      drawer.getByText("Open findings", { exact: true }),
    ).toBeVisible()
    await checkWidths()
    await drawer.getByRole("tab", { name: "Configuration" }).click()
    await expect(
      drawer.getByRole("button", { name: "Delete project" }),
    ).toBeDisabled()
    await checkWidths()
    await page.keyboard.press("Escape")
    await page.goto("/settings?tab=diagnostics")
    await page.getByText("Preview JSON").click()
    await expect(
      page.getByText("Diagnostics JSON", { exact: true }),
    ).toBeVisible()
    await checkWidths()
    await page.goto("/evidence")
    await page.getByRole("tab", { name: "Data Quality" }).click()
    await expect(
      page.getByText("Report completeness", { exact: true }),
    ).toBeVisible()
    await checkWidths()
  }
})

// Give each size its own browser context. This bounds navigation history
// and lets the report identify both the failing viewport and the route.
for (const viewport of responsiveViewports) {
  test(`Workbench routes fit ${viewport.width} × ${viewport.height}`, async ({
    page,
  }) => {
    test.setTimeout(60_000)
    await openWorkbench(page)
    await page.setViewportSize(viewport)
    for (const route of workbenchRoutes) {
      await test.step(route, async () => {
        await page.goto(route)
        await expect(page.getByRole("main")).toBeVisible()
        await page.keyboard.press("Tab")
        await expect(page.locator(":focus")).toBeVisible()
        await expectNoPageOverflow(page)
        await expectNoGlobalStatusStrip(page)
        await expectWqhdContainerBehavior(page, viewport)
      })
    }
  })
}

test("dense evidence and risk tables do not clip internal table content", async ({
  page,
}) => {
  await openWorkbench(page)
  await page.setViewportSize({ height: 956, width: 1470 })

  for (const route of ["/evidence", "/risk-acceptance"] as const) {
    await page.goto(route)
    await expect(page.getByRole("main")).toBeVisible()
    await expectNoPageOverflow(page)
    await expectNoHiddenTableClipping(page)
  }
})

test("mobile shell keeps compact health status without duplicate summary strip", async ({
  page,
}) => {
  await routeWorkbenchShell(page, { projects: [mockProject] })
  await page.setViewportSize({ height: 844, width: 390 })
  await page.goto("/settings")

  const statusSummary = page.getByLabel("Workbench status summary")
  const headerHealth = page.getByLabel(
    "Workspace health: Data services healthy",
  )
  await expect(statusSummary).toHaveCount(0)
  const visibleHeaderHealthText = await headerHealth.evaluate((element) =>
    Array.from(element.querySelectorAll("span"))
      .filter((span) => getComputedStyle(span).display !== "none")
      .map((span) => span.textContent?.trim())
      .filter(Boolean)
      .join(" "),
  )
  expect(visibleHeaderHealthText).toBe("Healthy")
  await expectNoPageOverflow(page)
})

test("desktop shell keeps sidebar pinned while long content scrolls internally", async ({
  page,
}) => {
  await openWorkbench(page)
  await page.setViewportSize({ height: 900, width: 1440 })
  await page.goto("/imports")
  await expect(
    page.getByRole("complementary", { name: "Workbench sidebar" }),
  ).toBeVisible()
  await expect(
    page.getByRole("region", { name: "Workbench page content" }),
  ).toBeVisible()
  await page.evaluate(() => {
    const content = document.querySelector<HTMLElement>(
      'section[aria-label="Workbench page content"]',
    )
    const spacer = document.createElement("div")
    spacer.setAttribute("aria-hidden", "true")
    spacer.style.minHeight = "1200px"
    content?.appendChild(spacer)
  })

  const metrics = await page.evaluate(() => {
    const sidebar = document.querySelector(
      'aside[aria-label="Workbench sidebar"]',
    )
    const content = document.querySelector<HTMLElement>(
      'section[aria-label="Workbench page content"]',
    )
    content?.scrollTo({ top: content.scrollHeight })
    const sidebarRect = sidebar?.getBoundingClientRect()
    const bottomLeftElement = document.elementFromPoint(24, innerHeight - 24)

    return {
      bodyOverflowY: getComputedStyle(document.body).overflowY,
      contentClientHeight: content?.clientHeight ?? 0,
      contentOverflowY: content ? getComputedStyle(content).overflowY : "",
      contentScrollHeight: content?.scrollHeight ?? 0,
      contentScrollTop: content?.scrollTop ?? 0,
      pageScrollY: scrollY,
      sidebarBottom: sidebarRect?.bottom ?? 0,
      sidebarHeight: sidebarRect?.height ?? 0,
      sidebarIsAtBottom:
        bottomLeftElement?.closest('aside[aria-label="Workbench sidebar"]') !==
        null,
      sidebarTop: sidebarRect?.top ?? 0,
      viewportHeight: innerHeight,
    }
  })

  expect(metrics.bodyOverflowY).toBe("hidden")
  expect(metrics.contentOverflowY).toBe("auto")
  expect(metrics.contentScrollHeight).toBeGreaterThan(
    metrics.contentClientHeight,
  )
  expect(metrics.contentScrollTop).toBeGreaterThan(0)
  expect(metrics.pageScrollY).toBe(0)
  expect(metrics.sidebarTop).toBe(0)
  expect(Math.round(metrics.sidebarHeight)).toBe(metrics.viewportHeight)
  expect(Math.round(metrics.sidebarBottom)).toBe(metrics.viewportHeight)
  expect(metrics.sidebarIsAtBottom).toBe(true)
})

test("wide tables fit at the sidebar boundary and compact queues use cards", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    findings: [mockFinding],
    projects: [mockProject],
  })

  for (const viewport of [
    { height: 900, width: 1440 },
    { height: 800, width: 1280 },
    { height: 800, width: 1279 },
    { height: 768, width: 1024 },
    { height: 768, width: 1000 },
  ]) {
    await page.setViewportSize(viewport)
    await page.goto("/triage")
    await expect(page.getByRole("main")).toBeVisible()
    await expectFindingsTableScrollContainment(page, viewport)
    await expect(
      page.getByRole("button", { name: /Quick view CVE-/ }).first(),
    ).toBeInViewport()
  }

  for (const width of [999, 768]) {
    await page.setViewportSize({ width, height: 1024 })
    await expect(
      page.getByRole("region", { name: "Findings remediation cards" }),
    ).toBeVisible()
    await expect(
      page.getByRole("table", { name: "Findings remediation queue" }),
    ).toBeHidden()
    await expectNoPageOverflow(page)
  }

  await page.setViewportSize({ height: 844, width: 390 })
  await page.goto("/triage")
  await expect(page.getByRole("main")).toBeVisible()
  await expectFindingsMobileCards(page)
})
