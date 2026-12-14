import { ChevronRight, RefreshCcw } from "lucide-react"
import { Input } from "@/components/ui/input"
import { VpwSectionHeader } from "@/components/vpw"
import {
  getImportFormat,
  type ImportReadinessCheck,
  type ParserPreview,
} from "@/lib/import-format-metadata"
import { importProviderReadiness } from "@/lib/provider-format"
import {
  fileSizeLabel,
  optionalContextItems,
  type ImportsWorkbenchProps,
} from "./imports-workbench-model"
import { PreviewSummary } from "./NewImportReviewPreview"
import { ReadinessOverview } from "./NewImportReviewReadiness"
import {
  ReviewPackageSummary,
  ReviewPreflightSummary,
} from "./NewImportReviewSummary"
import {
  ReviewSectionHeading,
  SettingsSummaryList,
} from "./NewImportReviewShared"

export function ReviewImportStep({
  attackSources,
  importWizard,
  onResolveMissingChange,
  parserPreview,
  providerStatus,
  readiness,
  selectedProject,
  supportedFormats,
}: ImportsWorkbenchProps & {
  parserPreview: ParserPreview
  readiness: readonly ImportReadinessCheck[]
}) {
  const format = getImportFormat(supportedFormats, importWizard.inputType)
  const providerData = importProviderReadiness(
    providerStatus,
    importWizard.providerSnapshotFile,
  )
  const resolveMissing = importWizard.resolveMissing ?? true
  const evidenceFileLabel = importWizard.file
    ? `${importWizard.file.name} - ${fileSizeLabel(importWizard.file)}`
    : "Required"
  const settingsItems = [
    { label: "Project", value: selectedProject?.name ?? "Required" },
    { label: "Input type", value: format?.label ?? "Required" },
    ...(importWizard.sbomScanner === "grype"
      ? [
          { label: "SBOM scan", value: "Grype" },
          {
            label: "SBOM subject",
            value: importWizard.sbomTargetRef || "Required",
          },
          {
            label: "Database updates",
            value:
              importWizard.sbomDbUpdate === false
                ? "Disabled; installed database only"
                : "Allowed",
          },
        ]
      : []),
    {
      label: "Evidence file",
      value: evidenceFileLabel,
    },
    {
      label: "Provider data",
      value: providerData.label,
    },
    ...optionalContextItems(importWizard, attackSources),
    {
      label: "Deterministic replay",
      value: importWizard.lockedProviderData ? "Yes" : "No",
      muted: !importWizard.lockedProviderData,
    },
    {
      label: "Unreported findings",
      value: resolveMissing ? "Resolve" : "Keep open",
      muted: !resolveMissing,
    },
  ]
  return (
    <section className="flex flex-col gap-5">
      <VpwSectionHeader title="Review import" />
      <ReviewPreflightSummary readiness={readiness} />
      <ReviewPackageSummary
        evidenceFile={evidenceFileLabel}
        inputType={format?.label ?? "Required"}
        projectName={selectedProject?.name ?? "Required"}
      />
      <label
        className="flex items-start gap-3 rounded-[var(--vpw-radius-lg)] border border-[var(--vpw-border-default)] bg-[var(--vpw-bg-card)] p-4 text-sm"
        htmlFor="resolve-missing"
      >
        <Input
          checked={resolveMissing}
          className="mt-1 size-4 min-w-4 shrink-0 p-0 accent-[var(--vpw-blue)] shadow-none"
          id="resolve-missing"
          name="resolveMissing"
          onChange={(event) => onResolveMissingChange(event.target.checked)}
          type="checkbox"
        />
        <span className="min-w-0 pt-px">
          <span className="inline-flex items-center gap-2 font-semibold text-[var(--vpw-text-primary)]">
            <RefreshCcw
              aria-hidden="true"
              className="size-4 text-[var(--vpw-text-muted)]"
            />
            Resolve findings this import no longer reports
          </span>
          <span className="mt-0.5 block text-xs leading-5 text-[var(--vpw-text-muted)]">
            Findings an earlier import of the same format reported for a target
            in this file are marked resolved when this file no longer lists
            them. Turn this off for partial exports. A later import that reports
            a resolved finding again reopens it.
          </span>
        </span>
      </label>
      <div className="grid gap-4 min-[1800px]:grid-cols-[minmax(0,1.05fr)_minmax(18rem,0.95fr)] min-[1800px]:items-start">
        <section className="min-w-0">
          <ReviewSectionHeading title="Preflight checks" />
          <ReadinessOverview readiness={readiness} />
        </section>
        <section className="min-w-0">
          <ReviewSectionHeading title="Local preview" />
          <PreviewSummary parserPreview={parserPreview} />
        </section>
      </div>
      <details className="group min-w-0 border-t border-[var(--vpw-border-subtle)] pt-3">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-left [&::-webkit-details-marker]:hidden">
          <span className="min-w-0">
            <span className="block text-base font-semibold text-[var(--vpw-text-primary)]">
              Import settings
            </span>
          </span>
          <ChevronRight
            aria-hidden="true"
            className="size-4 shrink-0 text-[var(--vpw-text-muted)] transition-transform group-open:rotate-90"
          />
        </summary>
        <SettingsSummaryList items={settingsItems} />
      </details>
    </section>
  )
}
