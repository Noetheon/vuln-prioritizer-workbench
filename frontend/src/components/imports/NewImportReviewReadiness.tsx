import { Check, ChevronRight, Circle, X } from "lucide-react"
import type { ImportReadinessCheck } from "@/lib/import-format-metadata"

export function ReadinessOverview({
  readiness,
}: {
  readiness: readonly ImportReadinessCheck[]
}) {
  const visibleChecks = readiness.filter(
    (check) =>
      check.id !== "asset-context" &&
      check.id !== "vex" &&
      check.id !== "attack-context",
  )
  const contextChecks = readiness.filter(
    (check) =>
      (check.id === "asset-context" ||
        check.id === "vex" ||
        check.id === "attack-context") &&
      (check.status === "passed" ||
        check.status === "warning" ||
        check.status === "error"),
  )
  return (
    <div className="mt-3">
      <div className="grid gap-2 sm:grid-cols-3">
        {visibleChecks.map((check) => (
          <ReadinessCompactRow check={check} key={check.id} />
        ))}
      </div>
      {contextChecks.length > 0 ? (
        <details className="group mt-3">
          <summary className="inline-flex cursor-pointer list-none items-center gap-2 text-sm font-medium text-[var(--vpw-text-secondary)] transition-colors hover:text-[var(--vpw-text-primary)] [&::-webkit-details-marker]:hidden">
            <ChevronRight
              aria-hidden="true"
              className="size-4 transition-transform group-open:rotate-90"
            />
            Context checks
          </summary>
          <div className="mt-2 grid gap-2 sm:grid-cols-3">
            {contextChecks.map((check) => (
              <ReadinessCompactRow check={check} key={check.id} />
            ))}
          </div>
        </details>
      ) : null}
      <details className="group mt-3">
        <summary className="inline-flex cursor-pointer list-none items-center gap-2 text-xs font-medium text-[var(--vpw-text-muted)] transition-colors hover:text-[var(--vpw-text-primary)] [&::-webkit-details-marker]:hidden">
          <ChevronRight
            aria-hidden="true"
            className="size-4 transition-transform group-open:rotate-90"
          />
          Full validation log
        </summary>
        <ReadinessList readiness={readiness} />
      </details>
    </div>
  )
}

function ReadinessCompactRow({ check }: { check: ImportReadinessCheck }) {
  return (
    <div
      className="flex min-w-0 items-center gap-2 rounded-[var(--vpw-radius-md)] border border-[var(--vpw-border-subtle)] bg-[var(--vpw-bg-card)] px-3 py-2"
      title={check.message || readinessStatusLabel(check.status)}
    >
      <ReadinessIcon status={check.status} />
      <span className="min-w-0 [overflow-wrap:anywhere] text-sm font-medium leading-5 text-[var(--vpw-text-primary)]">
        {readinessShortLabel(check)}
      </span>
      <span className="sr-only">
        {check.message || readinessStatusLabel(check.status)}
      </span>
    </div>
  )
}

const checkNames = {
  project: "Project",
  "input-type": "Input type",
  "evidence-file": "Evidence file",
  "file-type": "File type",
  "parser-preview": "Preview",
  "provider-data": "Provider data",
  "asset-context": "Asset context",
  vex: "VEX",
  "attack-context": "ATT&CK context",
  "sbom-target": "SBOM subject",
} satisfies Record<ImportReadinessCheck["id"], string>

function readinessShortLabel(check: ImportReadinessCheck) {
  const name = checkNames[check.id]
  if (check.status !== "passed") return `${name} · ${check.status}`
  if (check.id === "evidence-file") return "Evidence file selected"
  if (check.id === "file-type") return "File type matches"
  if (check.id === "parser-preview") return "Preview ready"
  if (check.id === "provider-data") return "Provider data ready"
  return check.label
}

function readinessStatusLabel(status: ImportReadinessCheck["status"]) {
  if (status === "passed") return "Ready."
  if (status === "warning") return "Warning, import can continue."
  if (status === "missing") return "Required before import."
  if (status === "error") return "Needs attention."
  return "Pending."
}

function ReadinessList({
  readiness,
}: {
  readiness: readonly ImportReadinessCheck[]
}) {
  return (
    <div className="mt-3 overflow-hidden rounded-[var(--vpw-radius-md)] border border-[var(--vpw-border-subtle)] bg-[var(--vpw-bg-card)] text-sm">
      {readiness.map((check) => (
        <div
          className="grid gap-2 border-b border-[var(--vpw-border-subtle)] px-3 py-2.5 last:border-b-0 sm:grid-cols-[1.25rem_minmax(8rem,0.8fr)_minmax(0,1.2fr)] sm:items-start"
          key={check.id}
        >
          <ReadinessIcon status={check.status} />
          <p className="min-w-0 font-medium text-[var(--vpw-text-primary)]">
            {checkNames[check.id]}{" "}
            <span className="text-[var(--vpw-text-muted)]">
              · {check.status}
            </span>
          </p>
          {check.message ? (
            <p className="min-w-0 text-xs leading-5 text-[var(--vpw-text-secondary)] [overflow-wrap:anywhere] sm:text-right">
              {check.message}
            </p>
          ) : null}
        </div>
      ))}
    </div>
  )
}

function ReadinessIcon({ status }: { status: ImportReadinessCheck["status"] }) {
  const className =
    status === "passed"
      ? "text-[var(--vpw-green)]"
      : status === "missing" || status === "error"
        ? "text-[var(--vpw-red)]"
        : status === "warning"
          ? "text-[var(--vpw-amber)]"
          : "text-[var(--vpw-text-muted)]"
  const Icon =
    status === "passed"
      ? Check
      : status === "missing" || status === "error"
        ? X
        : Circle
  return (
    <Icon
      aria-hidden="true"
      className={`mt-0.5 size-4 shrink-0 ${className}`}
    />
  )
}
