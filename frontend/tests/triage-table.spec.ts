import { expect, test } from "@playwright/test"
import {
  mockFinding,
  mockProject,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

const laptop = { width: 1280, height: 800 }

function queueFinding(index: number, overrides = {}) {
  return {
    ...mockFinding,
    asset_key: `payments-api-${index}`,
    asset_name: `payments-api-${index}`,
    cve_id: `CVE-2024-${String(1000 + index)}`,
    id: `finding-${index}`,
    owner: "team-payments-platform",
    risk_score: 99 - index,
    sla: { label: "Emergency", target_hours: 24 },
    sla_due_at: "2026-03-22T10:00:00Z",
    sla_state: "overdue" as const,
    ...overrides,
  }
}

test("the queue fits a 1,280 px laptop screen with every row action in view", async ({
  page,
}) => {
  await page.setViewportSize(laptop)
  await routeWorkbenchShell(page, {
    findings: [queueFinding(1), queueFinding(2), queueFinding(3)],
    projects: [mockProject],
  })

  await page.goto(`/triage?projectId=${mockProject.id}`)
  const table = page.getByRole("region", {
    name: "Findings table scroll region",
  })
  await expect(table).toContainText("CVE-2024-1001")

  const overflow = await table.evaluate(
    (element) => element.scrollWidth - element.clientWidth,
  )
  expect(overflow).toBeLessThanOrEqual(1)
  await expect(
    page.getByRole("button", { name: /Quick view CVE-2024-1001/ }),
  ).toBeInViewport()

  const cells = table
    .locator("tbody tr")
    .filter({ hasText: "CVE-2024-1001" })
    .locator("td")
  await expect(cells.nth(1)).toContainText("Critical")
  await expect(cells.nth(2)).toContainText("98.0")
  await expect(cells.nth(3)).toContainText("CVE-2024-1001")
  for (const index of [1, 2, 3, 4]) {
    const header = table.locator("thead th").nth(index)
    await expect(header.getByRole("button")).toHaveCount(1)
    expect(
      await header.evaluate((el) => el.scrollWidth - el.clientWidth),
    ).toBeLessThanOrEqual(1)
  }
  expect(
    await cells
      .locator(".vpw-badge__label")
      .evaluateAll(
        (labels) =>
          labels.filter((label) => label.scrollWidth > label.clientWidth)
            .length,
      ),
  ).toBe(0)
  // Score keeps its own sort control next to Priority.
  await expect(
    page.getByRole("button", { name: "Sort by Score" }),
  ).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Sort by Priority" }),
  ).toBeVisible()
})

test("SLA targets read in days, the date is labelled, and closed findings are not ranked", async ({
  page,
}) => {
  await page.setViewportSize(laptop)
  await routeWorkbenchShell(page, {
    findings: [
      queueFinding(1),
      queueFinding(2, {
        risk_score: 0,
        sla: { label: "Verification" },
        sla_due_at: null,
        sla_state: null,
        status: "fixed",
      }),
    ],
    projects: [mockProject],
  })

  await page.goto(`/triage?projectId=${mockProject.id}&status=all`)
  const rows = page
    .getByRole("region", { name: "Findings table scroll region" })
    .locator("tbody tr")
  await expect(rows).toHaveCount(2)

  const open = rows.filter({ hasText: "CVE-2024-1001" })
  await expect(open).toContainText("SLA Emergency · 1 day")
  await expect(open).toContainText("Overdue since")
  await expect(open).toContainText("Last seen")
  await expect(open).not.toContainText("24h")

  const fixed = rows.filter({ hasText: "CVE-2024-1002" })
  await expect(fixed).toContainText("Fixed")
  await expect(fixed).toContainText("Last seen")
  // No score badge: the priority cell holds only the muted priority.
  await expect(fixed.locator("td").nth(1)).toHaveText("Critical")
  await expect(fixed).not.toContainText("Verification")
})

test("choosing a view keeps the filters already set", async ({ page }) => {
  await page.setViewportSize(laptop)
  await routeWorkbenchShell(page, {
    findings: [queueFinding(1)],
    projects: [mockProject],
  })

  await page.goto(
    `/triage?projectId=${mockProject.id}&priority=critical&status=open`,
  )
  await expect(
    page.getByRole("region", { name: "Findings table scroll region" }),
  ).toContainText("CVE-2024-1001")

  await page.getByRole("combobox", { name: "Finding view" }).click()
  await page.getByRole("option", { exact: true, name: "Overdue" }).click()

  await expect(page).toHaveURL(/sla=overdue/)
  const url = new URL(page.url())
  expect(url.searchParams.get("priority")).toBe("critical")
  expect(url.searchParams.get("status")).toBe("open")
  await expect(page.getByText("Priority: Critical")).toBeVisible()
  await expect(page.getByText("Status: Open")).toBeVisible()
})

test("bulk actions stay in view while rows further down are chosen", async ({
  page,
}) => {
  await page.setViewportSize(laptop)
  await routeWorkbenchShell(page, {
    findings: Array.from({ length: 25 }, (_, index) => queueFinding(index + 1)),
    projects: [mockProject],
  })

  await page.goto(`/triage?projectId=${mockProject.id}&limit=25`)
  const lastRowCheckbox = page.getByRole("checkbox", {
    name: /Select CVE-2024-1025/,
  })
  await lastRowCheckbox.scrollIntoViewIfNeeded()
  await lastRowCheckbox.check()

  const bulkBar = page.getByRole("region", { name: "Bulk status change" })
  await expect(bulkBar).toContainText("1 finding selected")
  await expect(bulkBar).toBeInViewport()

  // Scrolling back to the top keeps the choice in sight.
  await page
    .getByRole("checkbox", { name: /Select CVE-2024-1001/ })
    .scrollIntoViewIfNeeded()
  await page.getByRole("checkbox", { name: /Select CVE-2024-1001/ }).check()
  await expect(bulkBar).toContainText("2 findings selected")
  await expect(bulkBar).toBeInViewport()
})

test("a wide queue shares the shell edges and exposes one active sort at a time", async ({
  page,
}) => {
  await page.setViewportSize({ width: 2560, height: 1289 })
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    findings: [queueFinding(1), queueFinding(2)],
  })
  await page.goto(`/triage?projectId=${mockProject.id}`)
  const table = page.getByRole("table", { name: "Findings remediation queue" })
  await expect(table).toContainText("CVE-2024-1001")
  for (const size of [2560, 1440, 1280]) {
    await page.setViewportSize({ width: size, height: 1289 })
    const geometry = await page
      .locator(".findings-queue-panel")
      .evaluate((panel) => {
        const rect = panel.getBoundingClientRect()
        const main = document.querySelector("main")!.getBoundingClientRect()
        const header = document.querySelector("h1")!.getBoundingClientRect()
        return [
          rect.left - header.left,
          main.right - rect.right - (header.left - main.left),
        ]
      })
    for (const delta of geometry) expect(Math.abs(delta)).toBeLessThanOrEqual(2)
    await expect(
      table.locator("tbody tr").first().locator("td").last(),
    ).toHaveCSS("box-shadow", "none")
    expect(
      await table
        .locator("tbody tr")
        .first()
        .locator("td")
        .nth(3)
        .evaluate((el) => el.clientWidth),
    ).toBeGreaterThanOrEqual(130)
  }
  for (const label of ["Finding", "Component", "Score", "Priority"]) {
    const button = table.getByRole("button", {
      name: `Sort by ${label}`,
      exact: true,
    })
    await button.click()
    const active = table.locator("th[aria-sort]")
    await expect(active).toHaveCount(1)
    await expect(active).toHaveText(label)
    const direction = await active.getAttribute("aria-sort")
    await button.click()
    await expect(active).toHaveAttribute(
      "aria-sort",
      direction === "ascending" ? "descending" : "ascending",
    )
  }
})
