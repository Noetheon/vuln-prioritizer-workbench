import { VpwPanel, VpwSectionHeader } from "@/components/vpw"
import { importProviderReadiness } from "@/lib/provider-format"
import { cn } from "@/lib/utils"
import {
  fileSizeLabel,
  optionalContextItems,
  type ImportsWorkbenchProps,
} from "./imports-workbench-model"

export function SummaryRail({
  inputTypeLabel,
  props,
}: {
  inputTypeLabel?: string
  props: ImportsWorkbenchProps
}) {
  return (
    <VpwPanel
      className="import-summary-rail flex min-w-0 flex-col gap-4"
      data-testid="import-summary-rail"
    >
      <VpwSectionHeader title="Import summary" />
      <dl className="grid border-t border-[var(--vpw-border-subtle)] text-sm">
        {[
          {
            label: "Project",
            value: props.selectedProject?.name ?? "Required",
          },
          ...(inputTypeLabel
            ? [{ label: "Input type", value: inputTypeLabel }]
            : []),
          ...(props.importWizard.file
            ? [
                {
                  label: "Evidence file",
                  value: `${props.importWizard.file.name} · ${fileSizeLabel(props.importWizard.file)}`,
                },
              ]
            : []),
          ...(props.importWizard.sbomScanner === "grype"
            ? [
                { label: "SBOM scan", value: "Grype" },
                {
                  label: "SBOM subject",
                  value: props.importWizard.sbomTargetRef || "Required",
                },
                {
                  label: "Database updates",
                  value:
                    props.importWizard.sbomDbUpdate === false
                      ? "Disabled"
                      : "Allowed",
                },
              ]
            : []),
          ...optionalContextItems(props.importWizard, props.attackSources),
          {
            label: "Provider data",
            value: importProviderReadiness(
              props.providerStatus,
              props.importWizard.providerSnapshotFile,
            ).label,
          },
          {
            label: "Deterministic replay",
            value: props.importWizard.lockedProviderData ? "Yes" : "No",
            muted: !props.importWizard.lockedProviderData,
          },
        ].map((item) => (
          <div
            className="border-b border-[var(--vpw-border-subtle)] py-2.5 last:border-0 last:pb-0"
            key={item.label}
          >
            <dt className="vpw-label">{item.label}</dt>
            <dd
              className={cn(
                "mt-1 min-w-0 font-medium text-[var(--vpw-text-primary)] [overflow-wrap:anywhere]",
                item.muted && "text-[var(--vpw-text-secondary)]",
              )}
            >
              {item.value}
            </dd>
          </div>
        ))}
      </dl>
    </VpwPanel>
  )
}
