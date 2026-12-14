import { VpwBadge, VpwSectionHeader } from "@/components/vpw"
import {
  acceptedFileInputValue,
  type ParserPreview,
} from "@/lib/import-format-metadata"
import { FileUploadField } from "./ImportsWorkbenchFileUploadField"
import type { ImportsWorkbenchProps } from "./imports-workbench-model"
import { SbomScanOptions } from "./NewImportSbomOptions"
import {
  AcceptedTypeChips,
  ParserPreviewPanel,
  uploadRequirementCopy,
} from "./NewImportUploadPreview"

export function UploadFileStep({
  format,
  importWizard,
  onFileChange,
  parserPreview,
  supportedFormats,
  onSbomScannerChange,
  onSbomTargetRefChange,
  onSbomDbUpdateChange,
}: Pick<
  ImportsWorkbenchProps,
  | "importWizard"
  | "onFileChange"
  | "onSbomScannerChange"
  | "onSbomTargetRefChange"
  | "onSbomDbUpdateChange"
> & {
  format: ImportsWorkbenchProps["supportedFormats"][number] | undefined
  parserPreview: ParserPreview
  supportedFormats: ImportsWorkbenchProps["supportedFormats"]
}) {
  const uploadRequirement =
    importWizard.sbomScanner === "grype"
      ? "Component inventory; vulnerability records are optional when scanning."
      : format
        ? uploadRequirementCopy(format)
        : "Attach the main evidence file."

  return (
    <section className="flex flex-col gap-4">
      <VpwSectionHeader title="Upload file" />
      <div className="rounded-[var(--vpw-radius-lg)] border border-[var(--vpw-border-default)] bg-[var(--vpw-bg-card)] p-3">
        <p className="mb-3 text-sm text-[var(--vpw-text-secondary)]">
          <strong className="text-[var(--vpw-text-primary)]">
            {format?.label ?? "Input type not selected"}
          </strong>
          {format ? ` · ${uploadRequirement}` : ""}
        </p>
        <FileUploadField
          accept={acceptedFileInputValue(format)}
          description={undefined}
          file={importWizard.file}
          fieldClassName="[&_[data-slot=field-label]]:sr-only"
          id="import-file"
          label="Evidence file"
          name="importFile"
          onFileChange={onFileChange}
          required
          selectedTone={importWizard.file ? "accepted" : "default"}
          showAcceptedText={false}
          showSelectedFileDescription={false}
        />
        {!importWizard.file && format?.extensions.length ? (
          <AcceptedTypeChips extensions={format.extensions} />
        ) : null}
      </div>
      <SbomScanOptions
        importWizard={importWizard}
        onSbomDbUpdateChange={onSbomDbUpdateChange}
        onSbomScannerChange={onSbomScannerChange}
        onSbomTargetRefChange={onSbomTargetRefChange}
      />
      {importWizard.file ? (
        <div className="rounded-[var(--vpw-radius-lg)] border border-[var(--vpw-border-default)] bg-[var(--vpw-bg-card)] p-3">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-base font-semibold text-[var(--vpw-text-primary)]">
              File check
            </h3>
            {parserPreview.state === "passed" ||
            parserPreview.state === "warning" ? (
              <VpwBadge
                tone={parserPreview.state === "warning" ? "warning" : "success"}
              >
                {parserPreview.state === "warning" ? "Warning" : "Passed"}
              </VpwBadge>
            ) : null}
          </div>
          <ParserPreviewPanel
            parserPreview={parserPreview}
            supportedFormats={supportedFormats}
          />
        </div>
      ) : null}
    </section>
  )
}
