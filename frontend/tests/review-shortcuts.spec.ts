import { expect, test } from "@playwright/test"
import {
  mockProject,
  mockFinding,
  mockWaiver,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

test("Triage shortcuts narrow matching findings and reset", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    findings: [
      { ...mockFinding, sla_state: "overdue" },
      {
        ...mockFinding,
        id: "second",
        cve_id: "CVE-2024-1001",
        priority: "high",
        in_kev: false,
        sla_state: "on_track",
      },
    ],
  })
  for (const [label, expected] of [
    ["Critical", mockFinding.cve_id],
    ["High", "CVE-2024-1001"],
    ["KEV", mockFinding.cve_id],
    ["Overdue", mockFinding.cve_id],
  ] as const) {
    await page.goto("/triage")
    const table = page.getByRole("table", {
      name: "Findings remediation queue",
    })
    await expect(table.locator("tbody tr")).toHaveCount(2)
    await page
      .getByRole("button", { name: `Filter by ${label} 1`, exact: true })
      .press("Enter")
    await expect(table.locator("tbody tr")).toHaveCount(1)
    await expect(table).toContainText(expected)
    await page.getByRole("button", { name: /Reset/i }).first().click()
    await expect(table.locator("tbody tr")).toHaveCount(2)
  }
})
test("review deadlines and expiry count distinct decisions", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    waivers: [
      {
        ...mockWaiver,
        status: "review_due",
        days_remaining: 45,
        matched_findings: 3,
      },
      { ...mockWaiver, id: "second", days_remaining: 2 },
      { ...mockWaiver, id: "third", status: "expired", days_remaining: 0 },
    ],
  })
  await page.goto("/risk-acceptance")
  const table = page.getByRole("table", {
    name: "Risk acceptance register table",
  })
  await page.getByRole("button", { name: "Review due · 1" }).click()
  await expect(table.locator("tbody tr")).toHaveCount(1)
  await expect(table).toContainText("Review due")
  await page.getByRole("button", { name: "Expiring in 30 days · 1" }).click()
  await expect(table.locator("tbody tr")).toHaveCount(1)
  await expect(table).toContainText("Expiring soon")
  await page
    .getByRole("button", { name: "Reset risk acceptance filters" })
    .click()
  await expect(table.locator("tbody tr")).toHaveCount(3)
})
