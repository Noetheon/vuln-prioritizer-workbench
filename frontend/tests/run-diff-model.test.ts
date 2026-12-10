import assert from "node:assert/strict"
import test from "node:test"

import type { AnalysisRunPublic, ProjectRunDiffPublic } from "../src/client/index.ts"
import {
  comparableBaselineRuns,
  defaultBaselineRunId,
  diffRowsForFilter,
  formatBaselineRunOption,
  formatSignedDelta,
} from "../src/components/imports/run-diff-model.ts"

function makeRun(
  id: string,
  startedAt: string,
  inputType = "grype-json",
  filename: string | null = "scan.json",
): AnalysisRunPublic {
  return {
    id,
    project_id: "proj-1",
    provider_snapshot_id: null,
    input_type: inputType,
    filename,
    status: "succeeded",
    started_at: startedAt,
    finished_at: startedAt,
  }
}

test("comparableBaselineRuns excludes target, project_state, and reevaluation runs", () => {
  const runs = [
    makeRun("run-3", "2026-12-10T12:00:00Z"),
    makeRun("run-state", "2026-12-10T11:30:00Z", "project_state", "state"),
    makeRun("run-reeval", "2026-12-10T11:15:00Z", "reevaluation", null),
    makeRun("run-1", "2026-12-10T10:00:00Z"),
    makeRun("run-2", "2026-12-10T11:00:00Z"),
  ]
  const candidates = comparableBaselineRuns(runs, "run-3")
  assert.deepEqual(
    candidates.map((r) => r.id),
    ["run-2", "run-1"],
  )
  assert.equal(defaultBaselineRunId(runs, "run-3"), "run-2")
  assert.equal(defaultBaselineRunId([makeRun("only", "2026-12-10T10:00:00Z")], "only"), "")
  // Fallback when target run is older than all candidates or missing from list
  assert.equal(defaultBaselineRunId(runs, "run-1"), "run-3")
  assert.equal(defaultBaselineRunId(runs, "missing-id"), "run-3")
})

test("formatBaselineRunOption formats filename and fallback label", () => {
  const named = formatBaselineRunOption(
    makeRun("12345678-abcd", "2026-12-10T11:45:00Z", "grype-json", "backend.grype.json"),
  )
  assert.match(named, /backend\.grype\.json/)
  assert.match(named, /\[12345678\]/)

  const unnamed = formatBaselineRunOption(
    makeRun("87654321-abcd", "2026-12-10T11:45:00Z", "cve-list", null),
  )
  assert.match(unnamed, /cve-list upload/)
})

test("diffRowsForFilter filters all change categories cleanly", () => {
  assert.deepEqual(diffRowsForFilter(null, "all"), [])

  const diff: ProjectRunDiffPublic = {
    project_id: "proj-1",
    base_run: {
      id: "run-1",
      input_type: "grype-json",
      status: "succeeded",
      started_at: "2026-12-10T10:00:00Z",
    },
    target_run: {
      id: "run-2",
      input_type: "grype-json",
      status: "succeeded",
      started_at: "2026-12-10T11:00:00Z",
    },
    summary: {
      base_finding_count: 2,
      target_finding_count: 2,
      finding_count_delta: 0,
      added_count: 1,
      resolved_count: 1,
      escalated_count: 1,
      downgraded_count: 1,
      unchanged_count: 0,
    },
    added: [{ finding_id: "f-add", cve_id: "CVE-2024-0001", dedup_key: "k1", change: "added" }],
    resolved: [{ finding_id: "f-res", cve_id: "CVE-2024-0002", dedup_key: "k2", change: "resolved" }],
    escalated: [{ finding_id: "f-esc", cve_id: "CVE-2024-0003", dedup_key: "k3", change: "escalated" }],
    downgraded: [{ finding_id: "f-down", cve_id: "CVE-2024-0004", dedup_key: "k4", change: "downgraded" }],
  }

  assert.deepEqual(
    diffRowsForFilter(diff, "all").map((r) => r.cve_id),
    ["CVE-2024-0003", "CVE-2024-0001", "CVE-2024-0004", "CVE-2024-0002"],
  )
  assert.deepEqual(diffRowsForFilter(diff, "added").map((r) => r.cve_id), ["CVE-2024-0001"])
  assert.deepEqual(diffRowsForFilter(diff, "resolved").map((r) => r.cve_id), ["CVE-2024-0002"])
  assert.deepEqual(diffRowsForFilter(diff, "escalated").map((r) => r.cve_id), ["CVE-2024-0003"])
  assert.deepEqual(diffRowsForFilter(diff, "downgraded").map((r) => r.cve_id), ["CVE-2024-0004"])

  const sparseDiff: ProjectRunDiffPublic = {
    project_id: "proj-1",
    base_run: diff.base_run,
    target_run: diff.target_run,
    summary: diff.summary,
  }
  assert.deepEqual(diffRowsForFilter(sparseDiff, "all"), [])
})

test("formatSignedDelta formats positive, negative, zero, and null values", () => {
  assert.equal(formatSignedDelta(4.25, 1), "+4.3")
  assert.equal(formatSignedDelta(-3, 0), "-3")
  assert.equal(formatSignedDelta(0, 0), "0")
  assert.equal(formatSignedDelta(0, 1), "0.0")
  assert.equal(formatSignedDelta(null), "n/a")
  assert.equal(formatSignedDelta(undefined), "n/a")
  assert.equal(formatSignedDelta(Number.NaN), "n/a")
})
