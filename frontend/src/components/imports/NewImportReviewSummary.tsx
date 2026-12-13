import { VpwStatusBanner } from "@/components/vpw"
import {
  type ImportReadinessCheck,
  readinessBlocksImport,
} from "@/lib/import-format-metadata"
import { ReviewMetric } from "./NewImportReviewShared"

export function ReviewPreflightSummary({
  readiness,
}: {
  readiness: readonly ImportReadinessCheck[]
}) {
  const blocked = readinessBlocksImport(readiness)
  const required = readiness.filter(
    (check) => !["asset-context", "vex", "attack-context"].includes(check.id),
  )
  const passed = required.filter((check) => check.status === "passed").length
  const warnings = readiness.filter((check) => check.status === "warning")
  const issues = readiness.filter(
    (check) => check.status === "warning" || readinessBlocksImport([check]),
  )
  return (
    <VpwStatusBanner
      title={blocked ? "Review required" : "Ready to import"}
      tone={blocked ? "critical" : warnings.length > 0 ? "warning" : "success"}
    >
      <p>
        {passed} of {required.length} required checks passed
        {warnings.length > 0
          ? ` · ${warnings.length} ${warnings.length === 1 ? "warning" : "warnings"}`
          : ""}
      </p>
      {issues.map((check) =>
        check.message ? (
          <p key={check.id} className="[overflow-wrap:anywhere]">
            {check.message}
          </p>
        ) : null,
      )}
    </VpwStatusBanner>
  )
}

export function ReviewPackageSummary({
  evidenceFile,
  inputType,
  projectName,
}: {
  evidenceFile: string
  inputType: string
  projectName: string
}) {
  return (
    <dl className="grid rounded-[var(--vpw-radius-lg)] border border-[var(--vpw-border-subtle)] bg-[var(--vpw-bg-panel)] text-sm md:grid-cols-[minmax(0,1fr)_minmax(0,0.9fr)_minmax(0,1.35fr)] md:divide-x md:divide-[var(--vpw-border-subtle)] lg:hidden">
      <ReviewMetric label="Project" value={projectName} />
      <ReviewMetric label="Input type" value={inputType} />
      <ReviewMetric label="Evidence file" value={evidenceFile} />
    </dl>
  )
}
