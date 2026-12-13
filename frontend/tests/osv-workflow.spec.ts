import { readFileSync } from "node:fs"
import { expect, test } from "@playwright/test"
import { osvFormatLabel } from "./workbench-route-mocks"
import { localApiHeaders } from "./workbench-runtime-helpers"

test("OSV report keeps the project and finding through acceptance and evidence", async ({
  page,
}) => {
  test.setTimeout(90000)
  const name = "OSV workflow " + Date.now().toString(36)
  const created = await page.request.post("/api/v1/projects/", {
    headers: localApiHeaders(),
    data: { name, description: "Synthetic dependency report" },
  })
  expect(created.ok()).toBeTruthy()
  const project = (await created.json()) as { id: string }
  await page.goto("/imports/new")
  await page.getByRole("combobox", { name: "Import project" }).click()
  await page.getByRole("option", { name, exact: true }).click()
  await page.getByRole("button", { name: new RegExp(osvFormatLabel) }).click()
  const next = page.getByRole("button", { name: "Continue" })
  await next.click()
  await page.getByLabel("Evidence file").setInputFiles({
    // Use an alias covered by the bundled snapshot, including on offline CI.
    buffer: Buffer.from(
      readFileSync(
        new URL("../../docs/examples/osv-demo.json", import.meta.url),
        "utf8",
      ).replace("CVE-2024-12345", "CVE-2024-3094"),
    ),
    mimeType: "application/json",
    name: "osv-demo.json",
  })
  await next.click()
  await expect(page.getByRole("heading", { name: "Add context" })).toBeVisible()
  await page
    .getByText("Advanced provider data and reviewed ATT&CK context")
    .click()
  await page.getByRole("button", { name: "Use demo snapshot" }).click()
  await page.getByLabel("Lock provider data for deterministic replay").check()
  await next.click()
  await page.getByRole("button", { name: "Start import" }).click()
  await expect(page).toHaveURL(/\/imports\/runs\//, { timeout: 30000 })
  const navigation = page.getByRole("navigation", {
    name: "Workbench navigation",
  })
  await navigation.getByRole("link", { name: "Assets" }).click()
  const assets = page.getByRole("table", { name: "Assets table" })
  const count = assets.getByRole("button", {
    name: /Open linked findings for requirements.txt/,
  })
  await expect(count).toHaveText("1", { timeout: 30000 })
  await count.focus()
  await page.keyboard.press("Enter")
  await expect(page.getByRole("dialog")).toContainText("CVE-2024-3094")
  await page.getByRole("link", { name: "Open findings" }).click()
  await expect(page).toHaveURL(/\/triage\?/)
  await page.getByRole("link", { name: "CVE-2024-3094", exact: true }).click()
  await expect(page.getByRole("main")).toContainText("demo-lib")
  await page.getByRole("button", { name: "Accept risk…" }).click()
  const dialog = page.getByRole("dialog", { name: "Accept risk" })
  await dialog.getByLabel("Acceptance owner").fill("demo-owner")
  await dialog
    .getByLabel("Acceptance reason")
    .fill("Synthetic workflow test pending a dependency update.")
  await dialog.getByLabel("Acceptance approval reference").fill("DEMO-781")
  await dialog.getByRole("button", { exact: true, name: "Accept risk" }).click()
  await expect(dialog).toBeHidden()
  await navigation.getByRole("link", { name: "Risk Acceptance" }).click()
  await page.reload()
  const register = page.getByRole("table", {
    name: "Risk acceptance register table",
  })
  await expect(register).toContainText("DEMO-781")
  await expect(register).toContainText("CVE-2024-3094")
  await navigation.getByRole("link", { name: "Evidence Center" }).click()
  await expect(
    page.getByRole("heading", { name: "Report scope" }),
  ).toBeVisible()
  await expect(
    page.getByRole("combobox", { name: "Report run" }),
  ).toContainText("Current project state · all findings")
  await expect(
    page.getByRole("combobox", { name: "Project", exact: true }),
  ).toContainText(name)
  expect(new URL(page.url()).searchParams.get("projectId")).toBe(project.id)
})
