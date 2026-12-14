import assert from "node:assert/strict"
import test from "node:test"
import {
  totalOpenFindings,
  openFindings,
} from "../src/components/projects/project-counts.ts"

test("open counts require complete summaries and keep known zero", () => {
  const projects = [{ id: "A" }, { id: "B" }, { id: "C" }]
  const A = { open_finding_count: 2, finding_count: 10 }
  const C = { open_finding_count: 0 }
  const incomplete = JSON.parse('{"finding_count":7}')
  assert.equal(openFindings(incomplete), null)
  assert.equal(openFindings(C), 0)
  assert.equal(totalOpenFindings(projects, { A, C }), null)
  assert.equal(totalOpenFindings(projects, { A, B: incomplete, C }), null)
  assert.equal(
    totalOpenFindings(projects, { A, B: { open_finding_count: 3 }, C }),
    5,
  )
})
