import { expect, test } from "@playwright/test"
import type {
  AnalysisRunPublic,
  AnalysisRunSummaryPublic,
  ReportPublic,
} from "../src/api-client"
import {
  mockFinding,
  mockProject,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

const runId = "run-reports-1"
const reportHtml = report("report-html", "executive-report.html", "html")
const reportZip = report("report-zip", "evidence-bundle.zip", "zip")

test("Evidence Center separates artifacts, decision, manifest, history, and data quality into tabs", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: { [runId]: runSummary() },
    runs: [analysisRun()],
  })
  await page.route(`**/api/v1/runs/${runId}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ count: 2, data: [reportHtml, reportZip] }),
    }),
  )
  await page.route(`**/api/v1/runs/${runId}/reports?*`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ count: 2, data: [reportHtml, reportZip] }),
    }),
  )
  await page.route(`**/api/v1/reports/${reportZip.id}/verify`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        id: "verification-1",
        report_id: reportZip.id,
        status: "succeeded",
        summary: { ok: true, verified_files: 2 },
      }),
    }),
  )

  await page.goto(`/evidence?projectId=${mockProject.id}&runId=${runId}`)

  await expect(
    page.getByRole("heading", { name: "Evidence Center" }),
  ).toBeVisible()
  await expect(page.getByRole("tab", { name: "Artifacts" })).toHaveAttribute(
    "aria-selected",
    "true",
  )
  await expect(
    page.getByRole("heading", { name: "Generated artifacts" }),
  ).toBeVisible()
  await expect(
    page.getByRole("heading", { name: "Recommended artifacts" }),
  ).toBeVisible()
  await expect(
    page.getByRole("table", { name: "Report history list" }),
  ).toContainText("evidence-bundle.zip")
  await expect(page.getByText("Executive Decision")).toHaveCount(0)
  async function checkTableFit() {
    const reports = page.getByRole("table", { name: "Report history list" })
    for (const width of [1000, 1024, 1280, 1440]) {
      await page.setViewportSize({ width, height: 900 })
      await expect(reports).toBeVisible()
      expect(
        await reports.evaluate(
          (el) => el.scrollWidth - (el.parentElement?.clientWidth ?? 0),
        ),
      ).toBeLessThanOrEqual(1)
      await expect(
        reports.getByRole("button", { name: "Verify evidence-bundle.zip" }),
      ).toBeVisible()
      expect(
        await reports
          .locator("th, td")
          .evaluateAll((cells) =>
            cells
              .filter((cell) => cell.scrollWidth > cell.clientWidth + 2)
              .map((cell) => cell.textContent),
          ),
      ).toEqual([])
    }
  }
  await checkTableFit()

  await page.getByRole("tab", { name: "Decision Summary" }).click()
  await expect(
    page.getByRole("heading", { exact: true, name: "Executive Decision" }),
  ).toBeVisible()
  await expect(page.getByText("Manifest metadata")).toHaveCount(0)

  await page.getByRole("tab", { name: "Manifest & Verification" }).click()
  await expect(page.getByText("Evidence lifecycle")).toBeVisible()
  await expect(page.getByText("Download Evidence ZIP")).toBeVisible()

  await page.getByRole("tab", { name: "History" }).click()
  await expect(
    page.getByRole("table", { name: "Report history list" }),
  ).toContainText("executive-report.html")

  await checkTableFit()
  await page.getByRole("tab", { name: "Data Quality" }).click()
  await expect(page.getByText("Parser errors", { exact: true })).toBeVisible()
  await expect(page.getByText("Ignored rows", { exact: true })).toBeVisible()
  const coverage = page
    .getByText("Report completeness", { exact: true })
    .locator("..")
  await expect(coverage).toContainText("2 of 3")
  await expect(coverage).toContainText("Missing Markdown")
})

test("Evidence Center run context stays compact on mobile", async ({
  page,
}) => {
  await page.setViewportSize({ height: 844, width: 390 })
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: { [runId]: runSummary() },
    runs: [analysisRun()],
  })
  await page.route(`**/api/v1/runs/${runId}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ count: 2, data: [reportHtml, reportZip] }),
    }),
  )
  await page.route(`**/api/v1/runs/${runId}/reports?*`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ count: 2, data: [reportHtml, reportZip] }),
    }),
  )

  await page.goto(`/evidence?projectId=${mockProject.id}&runId=${runId}`)
  await expect(
    page.getByRole("heading", { name: "Evidence Center" }),
  ).toBeVisible()

  const metrics = await page
    .locator(".evidence-run-context-panel")
    .evaluate((panel) => {
      const rect = panel.getBoundingClientRect()
      return {
        bodyOverflow:
          document.documentElement.scrollWidth -
          document.documentElement.clientWidth,
        height: rect.height,
        position: window.getComputedStyle(panel).position,
        right: rect.right,
        viewportWidth: document.documentElement.clientWidth,
      }
    })
  expect(metrics.bodyOverflow).toBeLessThanOrEqual(1)
  expect(metrics.position).toBe("static")
  expect(metrics.right).toBeLessThanOrEqual(metrics.viewportWidth + 1)
  expect(metrics.height).toBeLessThanOrEqual(360)
  const values = page.locator(".evidence-run-context-facts strong")
  await expect(values).toHaveCount(4)
  expect(
    await values.evaluateAll((items) =>
      items.every((item) => item.scrollWidth <= item.clientWidth + 1),
    ),
  ).toBe(true)
})

test("current-state scope distinguishes an empty project from a missing report", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    findings: [],
    runs: [analysisRun()],
  })
  await page.goto(`/evidence?projectId=${mockProject.id}`)
  await expect(
    page.getByRole("status", { name: "Current project state" }),
  ).toContainText("There are no findings in the current project.")
  await expect(
    page.getByText("No report on the current state yet"),
  ).toHaveCount(0)
})

test("Evidence Center reports on the current project state by default", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    findings: [
      mockFinding,
      { ...mockFinding, id: "state-finding-2", cve_id: "CVE-2024-1112" },
    ],
    runSummaries: { [runId]: runSummary() },
    runs: [analysisRun()],
  })
  const stateRun: AnalysisRunPublic = {
    ...analysisRun(),
    counts: { finding_count: 2 },
    filename: null,
    id: "run-state-1",
    input_type: "project_state",
    project_state_current: true,
    provider_snapshot_id: null,
    started_at: "2026-05-11T09:00:00Z",
    uploads: {},
  }
  const requests: unknown[] = []
  await page.route(
    `**/api/v1/projects/${mockProject.id}/state-report-jobs`,
    async (route) => {
      requests.push(route.request().postDataJSON())
      await page.route(`**/api/v1/projects/${mockProject.id}/runs/?*`, (runs) =>
        runs.fulfill({
          contentType: "application/json",
          body: JSON.stringify({ count: 2, data: [stateRun, analysisRun()] }),
        }),
      )
      await route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({
          analysis_run_id: stateRun.id,
          created_at: "2026-05-11T09:00:00Z",
          id: "workflow-state-1",
          kind: "report_generation",
          project_id: mockProject.id,
          status: "pending",
          title: "Generate html report",
        }),
      })
    },
  )
  await page.route(`**/api/v1/runs/${stateRun.id}/reports*`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ count: 0, data: [] }),
    }),
  )
  await page.route(`**/api/v1/projects/${mockProject.id}/reports*`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        count: 1,
        data: [report("report-import-1", "executive-report.html", "html")],
      }),
    }),
  )

  await page.goto(`/evidence?projectId=${mockProject.id}`)

  await expect(
    page.getByRole("combobox", { name: "Report run" }),
  ).toContainText("Current project state")
  await expect(
    page.getByRole("status", { name: "Current project state" }),
  ).toContainText("current status and priority of all 2 findings")
  await expect(
    page
      .getByRole("status", { name: "Current project state" })
      .locator('[data-slot="alert-title"]'),
  ).toHaveCount(0)
  const artifacts = page.getByRole("tabpanel", { name: "Artifacts" })
  await expect(
    artifacts.getByRole("heading", { name: "Recommended artifacts" }),
  ).toBeVisible()
  await expect(
    artifacts.getByRole("heading", { name: "Generated artifacts" }),
  ).toHaveCount(0)
  await expect(artifacts).not.toContainText(
    "No report on the current state yet",
  )
  await expect(artifacts).not.toContainText(
    "Generate an executive report, technical report",
  )

  await page.getByRole("tab", { name: "Manifest & Verification" }).click()
  await expect(page.getByText("1. Project scope selected")).toBeVisible()
  await expect(
    page.getByText(/Select a completed import run before/),
  ).toHaveCount(0)

  // The history spans the project, naming the run each report covers.
  await page.getByRole("tab", { name: "History" }).click()
  const history = page.getByRole("table", { name: "Report history list" })
  await expect(history).toContainText("executive-report.html")
  await expect(history).toContainText("reports-input.txt")
  await page.getByRole("tab", { name: "Artifacts" }).click()

  await page.getByRole("button", { name: "Generate evidence" }).first().click()
  const drawer = page.getByRole("dialog")
  await expect(drawer).toContainText("current state of the whole project")
  await drawer
    .getByRole("button", { name: /^Generate/ })
    .last()
    .click()

  await expect.poll(() => requests.length).toBe(1)
  expect(requests[0]).toMatchObject({ format: expect.any(String) })
  await expect(page).toHaveURL(/runId=run-state-1/)
  await expect(
    page.getByRole("status").filter({ hasText: "Recorded project state" }),
  ).toContainText("covers the whole project")
})

test("Evidence Center wraps long report names without changing the filename", async ({
  page,
}) => {
  const filename = "demo_workspace__occurrences_history_06.csv"
  const run = {
    ...analysisRun(),
    filename,
    uploads: { input: { original_filename: filename } },
  }
  await routeWorkbenchShell(page, { projects: [mockProject], runs: [run] })
  await page.setViewportSize({ width: 320, height: 800 })
  await page.goto(`/evidence?projectId=${mockProject.id}&runId=${runId}`)
  const selector = page.getByRole("combobox", { name: "Report run" })
  const notice = page.getByRole("status", { name: "Report scope" })
  const description = notice.locator('[data-slot="alert-description"]')
  for (const width of [320, 390, 714]) {
    await page.setViewportSize({ width, height: 844 })
    for (const field of [description, selector]) {
      await expect(field).toContainText(filename)
      expect(
        await field.evaluate((el) => el.scrollWidth - el.clientWidth),
      ).toBeLessThanOrEqual(1)
    }
    await selector.click()
    const option = page.getByRole("option", { name: filename })
    await expect(option).toBeVisible()
    await expect(option).toBeInViewport({ ratio: 0.99 })
    expect(
      await option.evaluate((el) => el.scrollWidth - el.clientWidth),
    ).toBeLessThanOrEqual(1)
    await option.click()
    await expect(selector).toContainText(filename)
  }
})

function analysisRun(): AnalysisRunPublic {
  return {
    filename: "reports-input.txt",
    finished_at: "2026-05-10T10:05:00Z",
    id: runId,
    input_type: "cve-list",
    project_id: mockProject.id,
    provider_snapshot_id: "demo",
    started_at: "2026-05-10T10:00:00Z",
    status: "succeeded",
    uploads: { input: { original_filename: "reports-input.txt" } },
  }
}

function runSummary(): AnalysisRunSummaryPublic {
  return {
    counts_by_priority: { critical: 1, high: 1 },
    created_findings: 2,
    filename: "reports-input.txt",
    finding_count: 2,
    finished_at: "2026-05-10T10:05:00Z",
    id: runId,
    ignored_lines: 1,
    input_type: "cve-list",
    kev_hits: 1,
    parse_errors: [
      {
        error_type: "invalid_cve",
        field: "cve_id",
        input_type: "cve-list",
        line: 4,
        message: "Invalid CVE",
      },
    ],
    project_id: mockProject.id,
    provider_degraded: false,
    provider_snapshot_id: "demo",
    started_at: "2026-05-10T10:00:00Z",
    status: "succeeded",
    updated_findings: 0,
    uploads: { input: { filename: "reports-input.txt" } },
  }
}

function report(id: string, filename: string, format: string): ReportPublic {
  return {
    analysis_run_id: runId,
    content_type: format === "zip" ? "application/zip" : "text/html",
    created_at: "2026-05-10T10:10:00Z",
    download_url: `/api/v1/reports/${id}/download`,
    filename,
    format,
    id,
    kind: "evidence",
    metadata_json: {},
    project_id: mockProject.id,
    sha256: "a".repeat(64),
    size_bytes: 2048,
  }
}
