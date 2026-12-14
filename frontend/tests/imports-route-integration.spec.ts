import { expect, type Locator, type Page, test } from "@playwright/test"
import type {
  AnalysisRunPublic,
  AnalysisRunSummaryPublic,
  ReportPublic,
} from "../src/api-client"
import {
  mockProject,
  mockWorkbenchCapabilities,
  osvFormatLabel,
  routeWorkbenchShell,
} from "./workbench-route-mocks"

const runOne = importRun("run-1", "historical-import-one.txt", 2)
const runTwo = importRun("run-2", "historical-import-two.txt", 4)

test("narrow history pairs short fields and keeps row actions together", async ({
  page,
}) => {
  const filename = "demo_workspace__occurrences.csv"
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runs: [
      {
        ...importRun("run-1", filename, 2),
        input_type: "generic-occurrence-csv",
      },
      runTwo,
    ],
  })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto(`/imports?projectId=${mockProject.id}`)
  const cards = page
    .getByRole("region", { name: "Recent import runs cards" })
    .getByRole("article")
  await expect(cards).toHaveCount(2)
  const source = cards.getByText(filename, { exact: true })
  await expect(source).toBeVisible()
  expect(
    await source.evaluate((element) => {
      const range = document.createRange()
      range.selectNodeContents(element)
      return range.toString()
    }),
  ).toBe(filename)
  for (const width of [320, 390, 714, 999]) {
    await page.setViewportSize({ width, height: 844 })
    const first = cards.first()
    const format = first.getByText("Generic occurrence CSV", { exact: true })
    await expect(format).toBeVisible()
    const truncated = await format.evaluate(
      (element) => element.scrollWidth > element.clientWidth,
    )
    expect(truncated, `Source format at ${width}px`).toBe(false)
    const sourceLines = await source.evaluate((element) =>
      Math.round(
        element.clientHeight / parseFloat(getComputedStyle(element).lineHeight),
      ),
    )
    expect(sourceLines, `Filename at ${width}px`).toBeLessThanOrEqual(2)
    const positions = await first.evaluate((card) => {
      const fields = Array.from(
        card.querySelectorAll<HTMLElement>("[data-column]"),
      )
      return fields.map((field) => {
        const { top, width } = field.getBoundingClientRect()
        return { top, width, overflow: field.scrollWidth - field.clientWidth }
      })
    })
    expect(positions).toHaveLength(9)
    for (const index of [1, 3, 5]) {
      expect(positions[index].top).toBe(positions[index + 1].top)
    }
    for (const index of [0, 7, 8]) {
      expect(positions[index].width).toBeGreaterThan(positions[1].width * 2)
    }
    expect(positions.every((field) => field.overflow <= 2)).toBe(true)
  }
  await page.setViewportSize({ width: 1000, height: 844 })
  await expect(
    page.getByRole("table", { name: "Recent import runs" }),
  ).toBeVisible()
  await expect(cards).toHaveCount(0)
})

test("new import retains its explicit project through an empty native select event", async ({
  page,
}) => {
  const otherProject = {
    ...mockProject,
    id: "project-other",
    name: "Other project",
  }
  await routeWorkbenchShell(page, { projects: [otherProject, mockProject] })
  await page.addInitScript((id) => {
    localStorage.setItem("vpw.selectedProjectId", id)
  }, otherProject.id)
  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  const projectSelect = page.getByRole("combobox", { name: "Import project" })
  await expect(projectSelect).toHaveText(mockProject.name)

  // Radix can emit an empty native value while its form options are registering.
  await page.locator('select[name="importProject"]').evaluate((element) => {
    const select = element as HTMLSelectElement
    select.value = ""
    select.dispatchEvent(new Event("change", { bubbles: true }))
  })
  await expect(projectSelect).toHaveText(mockProject.name)
  await expect(page).toHaveURL(`/imports/new?projectId=${mockProject.id}`)

  await projectSelect.click()
  await page
    .getByRole("option", { name: otherProject.name, exact: true })
    .click()
  await expect(projectSelect).toHaveText(otherProject.name)
  await expect(page).toHaveURL(`/imports/new?projectId=${otherProject.id}`)
})

test("only the first import offers a brief guide without fake step links", async ({
  page,
}) => {
  await routeWorkbenchShell(page, { projects: [mockProject], runs: [] })
  await page.goto(`/imports?projectId=${mockProject.id}`)
  await expect(page.getByRole("heading", { name: "Quick start" })).toBeVisible()
  await expect(page.getByLabel("Supported formats by category")).toContainText(
    "Simple inputs",
  )
  await expect(page.locator('a[href^="/imports/new"]')).toHaveCount(1)
})

test("imports center opens run detail and diagnostics drawer", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [runOne.id]: importRunSummary(runOne, 2),
      [runTwo.id]: importRunSummary(runTwo, 4),
    },
    runs: [runOne, runTwo],
  })
  await page.route(`**/api/v1/runs/${runTwo.id}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: [], count: 0 }),
    }),
  )

  await page.goto(`/imports?projectId=${mockProject.id}`)
  await expect(
    page.getByRole("heading", { name: "Imports" }).first(),
  ).toBeVisible()
  await expect(page.getByRole("link", { name: /New import/ })).toHaveAttribute(
    "href",
    `/imports/new?projectId=${mockProject.id}`,
  )
  await expect(page.getByLabel("Evidence file")).toHaveCount(0)

  const runTwoRow = page.getByRole("row", {
    name: /historical-import-two\.txt/,
  })
  await expect(
    page.getByRole("cell", { name: "historical-import-two.txt" }),
  ).toBeVisible()
  await expect(runTwoRow.getByRole("cell").nth(3)).toHaveText("4")
  await expect(page.getByRole("heading", { name: "Quick start" })).toHaveCount(
    0,
  )
  await expect(page.locator('a[href^="/imports/new"]')).toHaveCount(1)

  await runTwoRow
    .getByRole("button", { name: "View diagnostics for run run-2" })
    .click()
  const diagnostics = page.getByRole("dialog", { name: "Run diagnostics" })
  await expect(diagnostics).toContainText(runTwo.id)
  for (const tab of ["Summary", "Parser", "Upload", "Provider", "Raw"]) {
    await expect(diagnostics.getByRole("tab", { name: tab })).toBeVisible()
  }
  await page.keyboard.press("Escape")

  await runTwoRow
    .getByRole("link", { name: "View details for run run-2" })
    .click()
  await expect(page).toHaveURL(
    `/imports/runs/${runTwo.id}?projectId=${mockProject.id}`,
  )
  await expect(
    page.getByRole("heading", { name: "Import run run-2" }).first(),
  ).toBeVisible()
  for (const tab of [
    "Overview",
    "Review findings",
    "Diagnostics",
    "Evidence",
    "Metadata",
  ]) {
    await expect(page.getByRole("tab", { name: tab })).toBeVisible()
  }
  await expect(page.getByText("Evidence recorded")).toHaveCount(0)
  await expect(page.getByText("Optional context applied")).toHaveCount(0)
  await expect(page.getByText(/API does not expose/i)).toHaveCount(0)

  await page.reload()
  await expect(page).toHaveURL(
    `/imports/runs/${runTwo.id}?projectId=${mockProject.id}`,
  )
  await expect(page.getByRole("tab", { name: "Overview" })).toHaveAttribute(
    "aria-selected",
    "true",
  )
})

test("all run tabs stay clickable when the list wraps and generated runs have no fictitious file", async ({
  page,
}) => {
  const run = {
    ...runOne,
    filename: null,
    input_type: "reevaluation",
  } as AnalysisRunPublic
  const summary = {
    ...importRunSummary(run, 2),
    filename: null,
    uploads: {},
    input_type: "reevaluation",
  } as AnalysisRunSummaryPublic
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runs: [run],
    runSummaries: { [run.id]: summary },
  })
  await page.setViewportSize({ width: 320, height: 844 })
  await page.goto(`/imports/runs/${run.id}?projectId=${mockProject.id}`)
  await expect(
    page.getByRole("heading", { name: "Source details" }),
  ).toBeVisible()
  await expect(page.getByText("Original file", { exact: true })).toHaveCount(0)
  await expect(page.getByText(/reevaluation upload/i)).toHaveCount(0)
  const list = page.getByRole("tablist", { name: "Import run detail tabs" })
  const tabs = list.getByRole("tab")
  await expect(tabs).toHaveCount(5)
  for (const width of [320, 390, 714, 1440]) {
    await page.setViewportSize({ width, height: 844 })
    await list.scrollIntoViewIfNeeded()
    const missed = await list.evaluate((node) => {
      const bounds = node.getBoundingClientRect()
      return Array.from(node.querySelectorAll('[role="tab"]'))
        .filter((tab) => {
          const r = tab.getBoundingClientRect()
          const point = document.elementFromPoint(
            r.left + r.width / 2,
            r.top + r.height / 2,
          )
          return (
            r.bottom > bounds.bottom + 1 ||
            r.right > bounds.right + 1 ||
            !tab.contains(point)
          )
        })
        .map((tab) => tab.textContent)
    })
    expect(missed, `hidden tab at ${width}px`).toEqual([])
  }
  await page.setViewportSize({ width: 390, height: 844 })
  await list.getByRole("tab", { name: "Metadata" }).click()
  await expect(list.getByRole("tab", { name: "Metadata" })).toHaveAttribute(
    "aria-selected",
    "true",
  )
})

test("run detail tabs show triage CTA, imported evidence, and compact diagnostics metadata", async ({
  page,
}) => {
  const runWithMetadata = importRun("run-detail-rich", "rich-import.txt", 4)
  const summaryWithMetadata = importRunSummary(runWithMetadata, 4)
  summaryWithMetadata.workflow = {
    created_at: summaryWithMetadata.started_at,
    current_stage: "succeeded",
    handler: "import",
    id: "workflow-rich",
    kind: "import",
    progress_current: 6,
    progress_total: 6,
    status: "succeeded",
    title: "Import",
    updated_at:
      summaryWithMetadata.finished_at ?? summaryWithMetadata.started_at,
  }
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [runWithMetadata.id]: summaryWithMetadata,
    },
    runs: [runWithMetadata],
  })
  await page.route(`**/api/v1/runs/${runWithMetadata.id}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: [], count: 0 }),
    }),
  )

  await page.goto(
    `/imports/runs/${runWithMetadata.id}?projectId=${mockProject.id}`,
  )
  await expect(page.getByText("CVE list", { exact: true })).toBeVisible()
  await expect(page.getByText("Succeeded · 6/6", { exact: true })).toBeVisible()
  const started = page.getByRole("listitem").filter({
    has: page.getByText("Import started", { exact: true }),
  })
  const timestamp = started.getByText("May 10, 2026, 10:00 AM", { exact: true })
  await expect(timestamp).toBeVisible()
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 })
    await expect
      .poll(() =>
        timestamp.evaluate((element) => {
          const range = document.createRange()
          range.selectNodeContents(element)
          return new Set(Array.from(range.getClientRects(), (rect) => rect.top))
            .size
        }),
      )
      .toBe(1)
  }
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.getByRole("tab", { name: "Review findings" }).click()
  await expect(
    page.getByRole("heading", { name: "4 findings in this run" }),
  ).toBeVisible()
  await expect(page.getByText(/counts below refer to this run/)).toHaveCount(0)
  await expect(page.getByRole("link", { name: "Open Triage" })).toHaveAttribute(
    "href",
    `/triage?projectId=${mockProject.id}`,
  )
  await expect(page.getByText(/API does not expose/i)).toHaveCount(0)

  await page.getByRole("tab", { name: "Evidence" }).click()
  await expect(page.getByText("Imported evidence")).toBeVisible()
  await expect(page.getByText("rich-import.txt", { exact: true })).toBeVisible()
  await expect(page.getByText("sha256-rich-import")).toBeVisible()
  await expect(
    page.getByText("No report artifacts generated yet"),
  ).toBeVisible()
  for (const artifact of [
    "Technical Markdown",
    "Executive HTML",
    "Analysis JSON",
    "Findings CSV",
    "SARIF",
    "Evidence ZIP",
    "ATT&CK Navigator layer, if mapped",
  ]) {
    await expect(page.getByText(artifact)).toBeVisible()
  }
  await expect(
    page.getByRole("link", { name: "Open Evidence Center" }),
  ).toHaveAttribute(
    "href",
    `/evidence?projectId=${mockProject.id}&runId=${runWithMetadata.id}`,
  )

  await page.getByRole("tab", { name: "Diagnostics" }).click()
  await expect(page.getByText("Parser diagnostics")).toBeVisible()
  await expect(page.getByText("Rows read")).toBeVisible()
  await expect(page.getByText("Upload and provider")).toBeVisible()
  await expect(
    page.getByText("storage://imports/rich-import.txt", { exact: true }),
  ).toBeVisible()

  await page.getByRole("tab", { name: "Metadata" }).click()
  await expect(page.getByRole("button", { name: "Copy run ID" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Copy SHA256" })).toBeVisible()
  await expect(page.getByText("Raw metadata")).toBeVisible()
})

test("run detail evidence only verifies evidence bundles", async ({ page }) => {
  const runWithReports = importRun("run-with-reports", "reports-import.txt", 4)
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [runWithReports.id]: importRunSummary(runWithReports, 4),
    },
    runs: [runWithReports],
  })
  await page.route(`**/api/v1/runs/${runWithReports.id}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        count: 2,
        data: [
          reportArtifact(
            runWithReports,
            "csv-report",
            "csv",
            "report",
            "findings.csv",
          ),
          reportArtifact(
            runWithReports,
            "zip-report",
            "zip",
            "evidence-bundle",
            "evidence-bundle.zip",
          ),
        ],
      }),
    }),
  )

  await page.goto(
    `/imports/runs/${runWithReports.id}?projectId=${mockProject.id}`,
  )
  await page.getByRole("tab", { name: "Evidence" }).click()
  await expect(
    page.getByRole("heading", { name: "Generated report artifacts" }),
  ).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Download findings.csv" }),
  ).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Verify findings.csv" }),
  ).toHaveCount(0)
  await expect(
    page.getByRole("button", { name: "Download evidence-bundle.zip" }),
  ).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Verify evidence-bundle.zip" }),
  ).toBeVisible()
})

test("legacy imports runId search redirects to canonical run route", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [runTwo.id]: importRunSummary(runTwo, 4),
    },
    runs: [runTwo],
  })
  await page.route(`**/api/v1/runs/${runTwo.id}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: [], count: 0 }),
    }),
  )

  await page.goto(`/imports?projectId=${mockProject.id}&runId=${runTwo.id}`)
  await expect(page).toHaveURL(
    `/imports/runs/${runTwo.id}?projectId=${mockProject.id}`,
  )
  await expect(
    page.getByRole("heading", { name: "Import run run-2" }).first(),
  ).toBeVisible()
})

test("legacy import run route aliases resolve before run detail fetches", async ({
  page,
}) => {
  const uuidRunOne = importRun(
    "095da1b0-9888-46e6-8584-a93092cc31cc",
    "historical-import-one.txt",
    2,
  )
  const uuidRunTwo = importRun(
    "64a0cb9b-d4b4-47a5-a377-0b6e57c4d23b",
    "historical-import-two.txt",
    4,
  )
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [uuidRunOne.id]: importRunSummary(uuidRunOne, 2),
      [uuidRunTwo.id]: importRunSummary(uuidRunTwo, 4),
    },
    runs: [uuidRunOne, uuidRunTwo],
  })
  await page.route(`**/api/v1/runs/${uuidRunTwo.id}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: [], count: 0 }),
    }),
  )

  await page.goto(`/imports/runs/run-2?projectId=${mockProject.id}`)
  await expect(page).toHaveURL(
    `/imports/runs/${uuidRunTwo.id}?projectId=${mockProject.id}`,
  )
  await expect(page.getByText("Run detail unavailable")).toHaveCount(0)
  await expect(
    page.getByRole("heading", { name: "Import run 64a0cb9b" }).first(),
  ).toBeVisible()
  await expect(
    page
      .getByRole("definition")
      .filter({ hasText: "historical-import-two.txt" }),
  ).toBeVisible()
})

test("new import wizard gates the four-step flow", async ({ page }) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
  })

  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  await expect(page.getByRole("heading", { name: "New import" })).toBeVisible()
  await expect(
    page.getByRole("heading", { name: "Choose source" }),
  ).toBeVisible()
  await expect(page.getByTestId("import-wizard-command-bar")).toContainText(
    "Select an input type to continue.",
  )
  await expect(
    page.getByText("Select an input type to continue.", { exact: true }),
  ).toHaveCount(1)
  await expect(page.getByRole("button", { name: "Start import" })).toHaveCount(
    0,
  )

  await page.getByRole("button", { name: /Generic occurrence CSV/ }).click()
  await expect(
    page.getByRole("button", { name: "Continue", exact: true }),
  ).toBeEnabled()
  await expect(page.getByTestId("import-wizard-command-bar")).not.toContainText(
    "Selected",
  )
  await expect(page.getByTestId("import-wizard-command-bar")).not.toContainText(
    "Generic occurrence CSV",
  )
  await expect(
    page.getByTestId("import-summary-rail").locator("dt"),
  ).toHaveText([
    "Project",
    "Input type",
    "Provider data",
    "Deterministic replay",
  ])
  await page.getByRole("button", { name: "Continue" }).click()
  await expect(page.getByRole("heading", { name: "Upload file" })).toBeVisible()
  await expect(page.getByText("File check", { exact: true })).toHaveCount(0)
  await expect(
    page.getByText("Choose an evidence file to continue."),
  ).toBeVisible()
  await expect(page.getByRole("button", { name: "Continue" })).toBeDisabled()
  const addContextStep = page.getByRole("button", {
    name: "Add context",
    exact: true,
  })
  await expect(addContextStep).toBeDisabled()
  await expect(addContextStep).toHaveAccessibleDescription(
    "Upload a valid evidence file first.",
  )
  await expect(
    page.getByRole("list", { name: "Import steps" }),
  ).not.toContainText("Upload evidence first.")
  await expect(page.getByTestId("import-wizard-command-bar")).toContainText(
    "Choose an evidence file to continue.",
  )
  await expect(
    page.getByText("Choose an evidence file to continue.", { exact: true }),
  ).toHaveCount(1)
  await expect(page.getByRole("button", { name: "Start import" })).toHaveCount(
    0,
  )

  await page.getByLabel("Evidence file").setInputFiles({
    buffer: Buffer.from("cve_id\nCVE-2024-3094\n"),
    mimeType: "text/csv",
    name: "wizard-occurrences.csv",
  })
  await expect(page.getByText("File check", { exact: true })).toBeVisible()
  await expect(page.getByTestId("import-summary-rail")).toContainText(
    "wizard-occurrences.csv",
  )
  await expect(page.getByText("Parser preview", { exact: true })).toHaveCount(0)
  await expect(page.getByText("Accepted file types:")).toHaveCount(0)
  await expect(page.getByText("Accepted: .csv, text/csv")).toHaveCount(0)
  await expect(page.getByText("File type match")).toBeVisible()
  await expect(
    page.getByText(
      "If the file structure does not match the selected format, import may create fewer findings or skip rows.",
    ),
  ).toBeVisible()
  await expect(page.getByRole("button", { name: "Remove" })).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Continue", exact: true }),
  ).toBeEnabled()
  await page.getByRole("button", { name: "Continue" }).click()
  await expect(page.getByRole("heading", { name: "Add context" })).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Continue", exact: true }),
  ).toBeEnabled()
  await expect(page.getByLabel("ATT&CK source")).toBeHidden()
  await page
    .getByText("Advanced provider data and reviewed ATT&CK context")
    .click()
  await expect(page.getByLabel("ATT&CK source")).toBeVisible()
  await expect(
    page.getByLabel("Lock provider data for deterministic replay"),
  ).not.toBeChecked()
  await page.getByLabel("ATT&CK source").click()
  await page.getByRole("option", { name: "Local curated" }).click()
  await expect(page.getByText("ATT&CK context needs attention")).toBeVisible()
  await expect(page.getByRole("button", { name: "Continue" })).toBeDisabled()
  await page.getByLabel("Mapping file").fill("mapping.json")
  await expect(page.getByText("ATT&CK context needs attention")).toHaveCount(0)
  await expect(page.getByRole("button", { name: "Continue" })).toBeEnabled()
  await page.getByLabel("Asset context CSV").setInputFiles({
    buffer: Buffer.from("not csv"),
    mimeType: "text/plain",
    name: "asset-context.txt",
  })
  await expect(
    page.getByText("Asset context file needs attention"),
  ).toBeVisible()
  await expect(page.getByRole("button", { name: "Continue" })).toBeDisabled()
  await page.getByRole("button", { name: "Remove" }).click()
  await expect(page.getByTestId("import-summary-rail")).not.toContainText(
    "asset-context.txt",
  )
  await page.getByLabel("VEX overlay").setInputFiles({
    buffer: Buffer.from("{"),
    mimeType: "application/json",
    name: "bad-vex.json",
  })
  await expect(page.getByText("Invalid VEX overlay JSON.")).toBeVisible()
  await expect(page.getByTestId("import-summary-rail")).toContainText(
    "bad-vex.json",
  )
  await expect(page.getByRole("button", { name: "Continue" })).toBeDisabled()
  await page.getByRole("button", { name: "Remove" }).click()
  await page.getByRole("button", { name: "Continue" }).click()
  await expect(
    page.getByRole("heading", { name: "Review import" }),
  ).toBeVisible()
  await expect(page.getByText("Ready to import", { exact: true })).toBeVisible()
  await expect(page.getByText("Ready to import", { exact: true })).toHaveCount(
    1,
  )
  await expect(page.getByTestId("import-summary-rail")).not.toContainText(
    "Ready to import",
  )
  await expect(
    page.getByRole("heading", { name: "Preflight checks" }),
  ).toBeVisible()
  await expect(page.getByText("Updates expected")).toHaveCount(0)
  await expect(page.getByText("Updated findings")).toBeVisible()
  await expect(
    page.getByText("Available after import", { exact: true }).first(),
  ).toBeVisible()
  await expect(page.getByRole("button", { name: "Start import" })).toBeVisible()
})

test("new import distinguishes nonblocking provider warnings from passed checks", async ({
  page,
}) => {
  await routeWorkbenchShell(page, { projects: [mockProject] })
  await page.route("**/api/v1/providers/status", (route) =>
    route.fulfill({
      json: {
        status: "degraded",
        snapshot_mode: "demo",
        stale_after_hours: 72,
        import_provider_mode: "live",
        cache_age_seconds: 0,
        last_error: "Update timed out",
        warnings: [],
        snapshot: {
          id: "demo",
          mode: "demo",
          missing: false,
          selected_sources: ["epss", "kev"],
        },
        sources: [],
      },
    }),
  )
  await completeWizardToReview(page)
  const verdict = page
    .getByRole("status")
    .filter({ hasText: "Ready to import" })
  await expect(verdict).toHaveCount(1)
  await expect(verdict).toContainText(
    "5 of 6 required checks passed · 1 warning",
  )
  await expect(verdict).toContainText("Update timed out")
  await expect(
    page
      .getByText("Provider data · warning", { exact: true })
      .filter({ visible: true }),
  ).toBeVisible()
  await expect(page.getByRole("button", { name: "Start import" })).toBeEnabled()
  await expectNoHorizontalOverflow(page)
})

test("new import failure without run id stays on review with retry and back actions", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
  })
  await page.route(`**/api/v1/projects/${mockProject.id}/imports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      status: 400,
      body: JSON.stringify({
        detail: "Parser rejected the supplied evidence.",
      }),
    }),
  )

  await completeWizardToReview(page)
  await page.getByRole("button", { name: "Start import" }).click()

  await expect(page).toHaveURL(`/imports/new?projectId=${mockProject.id}`)
  await expect(page.getByRole("alert").getByText("Import failed")).toBeVisible()
  await expect(page.getByText("Ready to import", { exact: true })).toHaveCount(
    0,
  )
  await expect(
    page.getByText(/Parser rejected the supplied evidence/),
  ).toHaveCount(1)
  await expect(page.getByText("Import failed", { exact: true })).toHaveCount(1)
  await expect(page.getByRole("button", { name: "Retry import" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Back to file" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Start import" })).toHaveCount(
    0,
  )
  await expect(
    page.getByRole("button", { name: "Open diagnostics" }),
  ).toHaveCount(0)
  await expect(page.getByRole("link", { name: "Open run detail" })).toHaveCount(
    0,
  )
})

test("new import failure with run id stays on review and exposes diagnostics", async ({
  page,
}) => {
  const failedRun = {
    ...importRun("failed-run", "failed-import.csv", 0),
    diagnostics: {
      message: "Parser rejected the supplied evidence.",
      stage: "analysis",
    },
    error_message: "Parser rejected the supplied evidence.",
    status: "failed",
  } satisfies AnalysisRunPublic
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [failedRun.id]: {
        ...importRunSummary(failedRun, 0),
        parse_errors: [
          {
            error_type: "parser",
            input_type: failedRun.input_type,
            message: "Invalid row 2",
          },
        ],
        status: "failed",
      },
    },
    runs: [failedRun],
  })
  await page.route(`**/api/v1/projects/${mockProject.id}/imports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      status: 400,
      body: JSON.stringify({
        detail: {
          analysis_run_id: failedRun.id,
          message: "Parser rejected the supplied evidence.",
          parse_errors: [
            {
              error_type: "parser",
              input_type: failedRun.input_type,
              message: "Invalid row 2",
            },
          ],
        },
      }),
    }),
  )

  await completeWizardToReview(page)
  await page.getByRole("button", { name: "Start import" }).click()

  await expect(page).toHaveURL(`/imports/new?projectId=${mockProject.id}`)
  await expect(page.getByRole("alert").getByText("Import failed")).toBeVisible()
  await expect(page.getByText("Ready to import", { exact: true })).toHaveCount(
    0,
  )
  await expect(
    page.getByText(/Parser rejected the supplied evidence/),
  ).toHaveCount(1)
  await expect(page.getByText("Import failed", { exact: true })).toHaveCount(1)
  await expect(page.getByRole("button", { name: "Retry import" })).toHaveCount(
    0,
  )
  await expect(page.getByRole("button", { name: "Start import" })).toHaveCount(
    0,
  )
  await expect(page.getByRole("button", { name: "Back to file" })).toBeVisible()
  await expect(
    page.getByRole("button", { name: "Open diagnostics" }),
  ).toBeVisible()
  await expect(
    page.getByRole("link", { name: "Open run detail" }),
  ).toHaveAttribute(
    "href",
    `/imports/runs/${failedRun.id}?projectId=${mockProject.id}`,
  )
  await page.getByRole("button", { name: "Open diagnostics" }).click()
  await expect(
    page.getByRole("dialog", { name: "Run diagnostics" }),
  ).toContainText(failedRun.id)
})

test("new import wizard keeps desktop and mobile layouts within the viewport", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
  })

  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  await expect(page.getByRole("heading", { name: "New import" })).toBeVisible()
  await expectNoHorizontalOverflow(page)
  await expectElementWithinViewport(page.getByTestId("import-summary-rail"))

  await page.setViewportSize({ width: 1470, height: 956 })
  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  await expect(page.getByRole("heading", { name: "New import" })).toBeVisible()
  await expectNoHorizontalOverflow(page)
  const macbookLayoutBox = await page
    .locator(".imports-wizard-layout")
    .boundingBox()
  const macbookSummaryBox = await page
    .getByTestId("import-summary-rail")
    .boundingBox()
  const commandBarBox = await page
    .getByTestId("import-wizard-command-bar")
    .boundingBox()
  expect(macbookLayoutBox).not.toBeNull()
  expect(macbookSummaryBox).not.toBeNull()
  expect(commandBarBox).not.toBeNull()
  expect(
    await page
      .getByRole("region", { name: "Workbench page content" })
      .evaluate((element) => element.scrollTop),
  ).toBe(0)
  expect(
    Math.abs((macbookSummaryBox?.y ?? 0) - (macbookLayoutBox?.y ?? 0)),
  ).toBeLessThanOrEqual(1)
  expect(macbookSummaryBox?.x ?? 0).toBeGreaterThan(
    (macbookLayoutBox?.x ?? 0) + 600,
  )
  expect(commandBarBox?.y ?? 0).toBeGreaterThanOrEqual(0)
  expect(
    (commandBarBox?.y ?? 0) + (commandBarBox?.height ?? 0),
  ).toBeLessThanOrEqual(956 + 1)

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  await expect(page.getByRole("heading", { name: "New import" })).toBeVisible()
  await expectNoHorizontalOverflow(page)
  const mobileStepMetrics = await page
    .locator(".imports-step-nav__button")
    .evaluateAll((buttons) =>
      buttons.map((button) => button.getBoundingClientRect().height),
    )
  expect(Math.max(...mobileStepMetrics)).toBeLessThanOrEqual(72)
  const next = page.getByRole("button", { name: "Continue", exact: true })
  await expect(next).toBeInViewport({ ratio: 1 })
  await page.getByRole("button", { name: /Generic occurrence CSV/ }).click()
  await expect(next).toBeEnabled()
  await expect(next).toBeInViewport({ ratio: 1 })
  await page.getByTestId("import-summary-rail").scrollIntoViewIfNeeded()
  await expect(page.getByTestId("import-summary-rail")).toContainText(
    "Import summary",
  )
  await expectElementWithinViewport(page.getByTestId("import-summary-rail"))
})

test("run detail diagnostics drawer fills the mobile viewport without clipping", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runSummaries: {
      [runTwo.id]: importRunSummary(runTwo, 4),
    },
    runs: [runTwo],
  })
  await page.route(`**/api/v1/runs/${runTwo.id}/reports`, (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: [], count: 0 }),
    }),
  )

  await page.goto(`/imports/runs/${runTwo.id}?projectId=${mockProject.id}`)
  await page.getByRole("button", { name: "Diagnostics" }).click()
  const dialog = page.getByRole("dialog", { name: "Run diagnostics" })
  await expect(dialog).toBeVisible()
  // The drawer can cross the pixel tolerance while its slide-in is still running.
  await dialog.evaluate(async (panel) => {
    await Promise.all(
      panel.getAnimations().map((animation) => animation.finished),
    )
  })
  await expect
    .poll(() => drawerFitsMobileViewport(dialog), {
      message: "diagnostics drawer should settle inside the mobile viewport",
    })
    .toBe(true)
  const metrics = await drawerMetrics(dialog)
  expect(metrics.left).toBeGreaterThanOrEqual(0)
  expect(metrics.right).toBeLessThanOrEqual(metrics.viewportWidth + 1)
  expect(Math.abs(metrics.width - metrics.viewportWidth)).toBeLessThanOrEqual(2)
  const tabs = dialog.getByRole("tablist", { name: "Run diagnostics tabs" })
  const tabMetrics = await tabs.evaluate((element) => {
    const rect = element.getBoundingClientRect()
    return {
      height: rect.height,
      scrollWidth: element.scrollWidth,
      width: element.clientWidth,
    }
  })
  expect(tabMetrics.height).toBeLessThanOrEqual(48)
  expect(tabMetrics.scrollWidth).toBeLessThanOrEqual(tabMetrics.width + 1)
  await expect(dialog.getByRole("button", { name: "Copy run ID" })).toHaveCount(
    1,
  )
  await expect(dialog.getByText(runTwo.id, { exact: true })).toHaveCount(1)
  await page.setViewportSize({ width: 320, height: 844 })
  await expect
    .poll(() =>
      tabs.evaluate((list) => {
        const rows = new Map<number, number>()
        for (const tab of list.querySelectorAll<HTMLElement>('[role="tab"]')) {
          const row = tab.offsetTop
          rows.set(row, (rows.get(row) ?? 0) + 1)
        }
        return {
          layout: Array.from(rows.values()),
          fits: list.scrollWidth <= list.clientWidth + 1,
        }
      }),
    )
    .toEqual({ layout: [3, 2], fits: true })
  await expect(dialog.getByRole("tabpanel").locator("dd").first()).toHaveText(
    "Succeeded",
  )
  expect(
    await dialog
      .getByRole("tabpanel")
      .locator("dd")
      .first()
      .evaluate((status) => status.getBoundingClientRect().height),
  ).toBeLessThanOrEqual(24)
  await expect(
    dialog.getByRole("link", { name: "Review findings" }),
  ).toBeVisible()
  await expect(
    dialog.getByRole("link", { name: "Open run detail" }),
  ).toBeVisible()
  await expectNoHorizontalOverflow(page)
})

test("selected formats stay highlighted on striped rows and on hover", async ({
  page,
}) => {
  await routeWorkbenchShell(page, { projects: [mockProject] })
  await page.goto(`/imports/formats?projectId=${mockProject.id}`)
  const table = page.getByRole("table", { name: "Supported import formats" })
  const rows = table.locator("tbody tr")
  await expect(rows.first()).toBeVisible()

  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme })
    const selectionColor = await table.evaluate((element) => {
      const probe = document.createElement("span")
      probe.style.backgroundColor = getComputedStyle(element)
        .getPropertyValue("--vpw-bg-info")
        .trim()
      return probe.style.backgroundColor
    })
    expect(selectionColor).not.toBe("")
    for (const index of [1, 0]) {
      const row = rows.nth(index)
      const cell = row.getByRole("cell").first()
      await cell.getByRole("button").click()
      await expect(row).toHaveClass(/vpw-table-row--selected/)
      await page.mouse.move(1, 1)
      await expect(cell).toHaveCSS("background-color", selectionColor)
      await cell.hover()
      await expect(cell).toHaveCSS("background-color", selectionColor)
      await expect(
        rows
          .nth(1 - index)
          .getByRole("cell")
          .first(),
      ).not.toHaveCSS("background-color", selectionColor)
    }
  }
})

test("supported formats search and category filters stay constrained", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
  })

  await page.goto(`/imports/formats?projectId=${mockProject.id}`)
  await expect(
    page.getByRole("heading", { name: "Supported formats" }),
  ).toBeVisible()
  await expect(page.getByRole("button", { name: osvFormatLabel })).toBeVisible()
  await expect(page.getByText("GHSA")).toHaveCount(0)
  await expect(page.getByText("Snyk")).toHaveCount(0)

  const formatsTable = page.getByRole("table", {
    name: "Supported import formats",
  })
  await expect(formatsTable.getByRole("row")).toHaveCount(12)
  await expect(formatsTable).toContainText("CycloneDX SBOM JSON")
  await page.getByRole("button", { name: osvFormatLabel }).click()
  await expect(
    page.getByRole("heading", { name: osvFormatLabel }),
  ).toBeVisible()
  await page.getByRole("button", { name: "Nessus XML" }).click()
  await expect(page.getByText(/Workbench does not scan networks/)).toBeVisible()
  await page.getByRole("button", { name: "OpenVAS XML" }).click()
  await expect(
    page.getByRole("heading", { name: "OpenVAS XML" }),
  ).toBeInViewport()
  await expect(
    page.getByText(/Parsed locally from supplied exports/),
  ).toBeVisible()
  await page.getByLabel("Search formats").fill("nessus")
  await expect(formatsTable).toContainText("Nessus XML")
  await expect(formatsTable).not.toContainText("Trivy JSON")
  await expect(page.getByRole("heading", { name: "Nessus XML" })).toBeVisible()
  await expect(page.getByText(/Workbench does not scan networks/)).toBeVisible()

  await page.getByLabel("Search formats").fill("definitely-not-supported")
  await expect(
    page.getByText('No supported format matches "definitely-not-supported".'),
  ).toBeVisible()
  await expect(page.getByRole("heading", { name: "Nessus XML" })).toHaveCount(0)
  await page.getByRole("button", { name: "Clear search" }).click()
  await expect(formatsTable.getByRole("row")).toHaveCount(12)

  await page.getByLabel("Search formats").fill("")
  await page.getByRole("combobox", { name: "Category" }).click()
  await page.getByRole("option", { name: "SBOM / dependency data" }).click()
  await expect(formatsTable).toContainText("CycloneDX SBOM JSON")
  await expect(formatsTable).not.toContainText(osvFormatLabel)
  await expect(formatsTable).toContainText("SPDX SBOM JSON")
  await expect(formatsTable).not.toContainText("Nessus XML")
  await expect(
    page.getByRole("heading", { name: "CycloneDX SBOM JSON" }),
  ).toBeVisible()

  await page.getByRole("button", { name: "CycloneDX SBOM JSON" }).click()
  await expect(
    page.getByRole("button", { name: "View details" }).first(),
  ).toBeVisible()
  await expect(
    formatsTable
      .getByRole("row", { name: /CycloneDX SBOM JSON/ })
      .getByRole("cell", {
        name: "Components and vulnerabilities",
        exact: true,
      }),
  ).toBeVisible()
  await expect(page.getByText("vex capable")).toHaveCount(0)
  await expect(
    page.getByText(
      "plain SBOM-only BOM without vulnerabilities is not sufficient",
    ),
  ).toBeVisible()
  await expect(formatsTable).not.toContainText('{"bomFormat"')
  await expect(page.getByRole("button", { name: "Copy example" })).toBeVisible()
  await expect(
    page.getByRole("link", { name: "Start import with this format" }),
  ).toHaveAttribute(
    "href",
    `/imports/new?projectId=${mockProject.id}&input_type=cyclonedx-json`,
  )
})

test("supported formats use mobile selection cards instead of a wide table", async ({
  page,
}) => {
  await page.setViewportSize({ height: 844, width: 390 })
  const capabilities = structuredClone(mockWorkbenchCapabilities)
  const first = capabilities.import_formats?.[0]
  if (!first) throw new Error("Missing test format")
  first.short_description = first.expected_shape
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    capabilities,
  })

  await page.goto(`/imports/formats?projectId=${mockProject.id}`)
  await expect(
    page.getByText("Expected shape", { exact: true }).filter({ visible: true }),
  ).toBeVisible()
  await expect(page.getByText("About this format")).toHaveCount(0)
  await expect(
    page.getByRole("heading", { name: "Supported formats" }),
  ).toBeVisible()

  const mobileList = page.getByLabel("Supported import formats mobile list")
  await expect(page.getByLabel("Supported import formats cards")).toHaveCount(0)
  await expect(mobileList).toBeVisible()
  await expect(
    mobileList.getByRole("button", { name: /CVE list/ }),
  ).toBeVisible()
  await expect(
    page.getByRole("table", { name: "Supported import formats" }),
  ).toHaveCount(0)

  for (const width of [768, 960, 999]) {
    await page.setViewportSize({ width, height: 900 })
    await expect(mobileList).toBeVisible()
    await expectNoHorizontalOverflow(page)
  }
  await page.setViewportSize({ width: 1000, height: 900 })
  const table = page.getByRole("table", { name: "Supported import formats" })
  await expect(table).toBeVisible()
  await expect(mobileList).toBeHidden()
  expect(
    await table.evaluate(
      (el) =>
        el.getBoundingClientRect().width - (el.parentElement?.clientWidth ?? 0),
    ),
  ).toBeLessThanOrEqual(1)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.getByLabel("Search formats").fill("nessus")
  await expect(
    mobileList.getByRole("button", { name: /Nessus XML/ }),
  ).toBeVisible()
  await expect(
    mobileList.getByRole("button", { name: /Trivy JSON/ }),
  ).toHaveCount(0)
  await expectNoHorizontalOverflow(page)
})

async function completeWizardToReview(page: Page) {
  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  await page.getByRole("button", { name: /Generic occurrence CSV/ }).click()
  await page.getByRole("button", { name: "Continue" }).click()
  await page.getByLabel("Evidence file").setInputFiles({
    buffer: Buffer.from("cve_id\nCVE-2024-3094\n"),
    mimeType: "text/csv",
    name: "wizard-occurrences.csv",
  })
  await expect(page.getByRole("heading", { name: "File check" })).toBeVisible()
  await page.getByRole("button", { name: "Continue" }).click()
  await page.getByRole("button", { name: "Continue" }).click()
  await expect(
    page.getByRole("heading", { name: "Review import" }),
  ).toBeVisible()
}

async function expectNoHorizontalOverflow(page: Page) {
  const metrics = await page.evaluate(() => {
    const documentElement = document.documentElement
    return {
      bodyScrollWidth: document.body.scrollWidth,
      documentScrollWidth: documentElement.scrollWidth,
      viewportWidth: documentElement.clientWidth,
    }
  })
  expect(metrics.bodyScrollWidth).toBeLessThanOrEqual(metrics.viewportWidth + 1)
  expect(metrics.documentScrollWidth).toBeLessThanOrEqual(
    metrics.viewportWidth + 1,
  )
}

async function expectElementWithinViewport(locator: Locator) {
  const metrics = await drawerMetrics(locator)
  expect(metrics.left).toBeGreaterThanOrEqual(0)
  expect(metrics.right).toBeLessThanOrEqual(metrics.viewportWidth + 1)
  expect(metrics.width).toBeLessThanOrEqual(metrics.viewportWidth + 1)
}

async function drawerFitsMobileViewport(locator: Locator) {
  const metrics = await drawerMetrics(locator)
  return (
    metrics.left >= 0 &&
    metrics.right <= metrics.viewportWidth + 1 &&
    Math.abs(metrics.width - metrics.viewportWidth) <= 2
  )
}

async function drawerMetrics(locator: Locator) {
  return locator.evaluate((element) => {
    const rect = element.getBoundingClientRect()
    return {
      left: rect.left,
      right: rect.right,
      viewportWidth: document.documentElement.clientWidth,
      width: rect.width,
    }
  })
}

function importRun(
  id: string,
  filename: string,
  findingCount: number,
): AnalysisRunPublic {
  return {
    counts: {
      created_findings: findingCount,
      finding_count: findingCount,
      ignored_lines: 0,
      rows_read: findingCount,
      updated_findings: 0,
    },
    filename,
    finished_at: "2026-05-10T10:05:00Z",
    id,
    uploads: {
      input: {
        original_filename: filename,
        sha256: `sha256-${filename.replace(".txt", "")}`,
        storage_ref: `storage://imports/${filename}`,
      },
    },
    input_type: "cve-list",
    project_id: mockProject.id,
    provider_snapshot_id: "demo",
    started_at: "2026-05-10T10:00:00Z",
    status: "succeeded",
  }
}

function importRunSummary(
  run: AnalysisRunPublic,
  findingCount: number,
): AnalysisRunSummaryPublic {
  return {
    created_findings: findingCount,
    filename: run.filename ?? null,
    finding_count: findingCount,
    finished_at: run.finished_at ?? null,
    id: run.id,
    ignored_lines: 0,
    input_type: run.input_type,
    uploads: {
      input: {
        filename: run.filename,
        sha256: `sha256-${(run.filename ?? "upload").replace(".txt", "")}`,
        storage_ref: `storage://imports/${run.filename ?? "upload"}`,
      },
    },
    parse_errors: [],
    project_id: run.project_id,
    provider_degraded: false,
    provider_snapshot_id: run.provider_snapshot_id,
    started_at: run.started_at ?? "2026-05-10T10:00:00Z",
    status: run.status ?? "succeeded",
    updated_findings: 0,
  }
}

function reportArtifact(
  run: AnalysisRunPublic,
  id: string,
  format: string,
  kind: string,
  filename: string,
): ReportPublic {
  return {
    analysis_run_id: run.id,
    content_type: format === "zip" ? "application/zip" : "text/csv",
    created_at: "2026-05-10T10:10:00Z",
    download_url: `/api/v1/reports/${id}/download`,
    filename,
    format,
    id,
    kind,
    project_id: run.project_id,
    sha256: `sha256-${id}`,
    size_bytes: 1234,
  }
}

test("download full run diff beyond preview and export only filtered changes", async ({
  page,
}) => {
  await routeWorkbenchShell(page, {
    projects: [mockProject],
    runs: [runOne, runTwo],
    runSummaries: { [runTwo.id]: importRunSummary(runTwo, 4) },
  })
  await page.route("**/runs/diff?*", (route) =>
    route.fulfill({
      json: {
        project_id: mockProject.id,
        base_run: runOne,
        target_run: runTwo,
        summary: { added_count: 51, resolved_count: 1, risk_index_delta: -1.5 },
        added: Array.from({ length: 51 }, (_, i) => ({
          change: "added",
          finding_id: `f${i}`,
          cve_id: `CVE-2024-${1000 + i}`,
          dedup_key: `key${i}`,
        })),
        resolved: [
          {
            change: "resolved",
            finding_id: "gone",
            cve_id: "CVE-2024-9900",
            dedup_key: "=note",
          },
        ],
      },
    }),
  )
  await page.goto(`/imports/runs/${runTwo.id}?projectId=${mockProject.id}`)
  await page.getByRole("tab", { name: "Review findings" }).click()
  await expect(page.getByText(/Showing first 50 of 52/)).toBeVisible()
  const changes = page.getByRole("table", { name: "Changes from baseline" })
  await expect(changes).toBeVisible()
  await page.setViewportSize({ width: 320, height: 820 })
  await expect(page.getByText("Risk index change -1.5")).toBeVisible()
  await expect(
    page
      .getByRole("group", { name: "Filter diff changes" })
      .getByRole("button"),
  ).toHaveCount(5)
  await expect(page.getByText("Added CVEs")).toHaveCount(0)
  const cards = page.getByRole("region", {
    name: "Changes from baseline cards",
  })
  await expect(changes).toBeHidden()
  await expect(cards.getByRole("article")).toHaveCount(50)
  await expect(
    cards.getByRole("link", { name: "CVE-2024-1000" }),
  ).toHaveAttribute("href", /\/findings\/f0/)
  await expectNoHorizontalOverflow(page)
  async function download(format: string) {
    const waiting = page.waitForEvent("download")
    await page.getByRole("button", { name: `Export diff as ${format}` }).click()
    const file = await waiting
    const stream = await file.createReadStream()
    return (await import("node:stream/consumers")).text(stream)
  }
  expect(JSON.parse(await download("JSON")).changes).toHaveLength(52)
  await page.getByRole("button", { name: "Resolved (1)" }).click()
  const csv = await download("CSV")
  expect(csv).toContain('"\'=note"')
  expect(csv).not.toContain("CVE-2024-1000")
  expect(csv.split("\r\n")).toHaveLength(3)
})

test("dropping a file uses the same validation as the file chooser", async ({
  page,
}) => {
  await routeWorkbenchShell(page, { projects: [mockProject] })
  await page.goto(`/imports/new?projectId=${mockProject.id}`)
  await page.getByRole("button", { name: /Generic occurrence CSV/ }).click()
  const next = page.getByRole("button", { name: "Continue" })
  await next.click()
  const zone = page
    .locator('label[for="import-file"]')
    .filter({ hasText: "Choose or drop a file" })
  const csv = {
    name: "sample.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("cve_id\nCVE-2024-3094\n"),
  }
  await zone.drop({ files: [csv, csv] })
  await expect(
    page.getByRole("alert").filter({ hasText: "Drop one file at a time." }),
  ).toBeVisible()
  await expect(next).toBeDisabled()
  await zone.drop({ files: csv })
  await expect(page.getByText("Drop one file at a time.")).toHaveCount(0)
  await expect(page.getByTestId("import-summary-rail")).toContainText(
    "sample.csv",
  )
  await expect(page.getByText("File check", { exact: true })).toBeVisible()
  await expect(next).toBeEnabled()
  await page.getByRole("button", { name: "Remove" }).click()
  await expect(next).toBeDisabled()
  await expect(page.getByText("File check", { exact: true })).toHaveCount(0)
})
