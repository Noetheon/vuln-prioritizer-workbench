import { ChevronRight, Download, ShieldCheck, Table2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { VpwSectionHeader, VpwStatusBanner } from "@/components/vpw"
import type { ImportReadinessCheck } from "@/lib/import-format-metadata"
import { FileUploadField } from "./ImportsWorkbenchFileUploadField"
import { ProviderAttackOptions } from "./ImportsWorkbenchProviderOptions"
import type { ImportsWorkbenchProps } from "./imports-workbench-model"

export function AddContextStep(
  props: ImportsWorkbenchProps & {
    readiness: readonly ImportReadinessCheck[]
  },
) {
  const assetContextCheck = props.readiness.find(
    (check) => check.id === "asset-context",
  )
  const vexCheck = props.readiness.find((check) => check.id === "vex")
  const attackContextCheck = props.readiness.find(
    (check) => check.id === "attack-context",
  )
  const assetContextReady = assetContextCheck?.status === "passed"
  const vexReady = vexCheck?.status === "passed"
  return (
    <section className="flex flex-col gap-5">
      <VpwSectionHeader title="Add context (optional)" />
      <div className="grid gap-4 md:grid-cols-2">
        <FileUploadField
          accept=".csv,text/csv"
          acceptedLabel=".csv"
          description={undefined}
          emptyIcon={<Table2 aria-hidden="true" className="size-5" />}
          file={props.importWizard.assetContextFile}
          id="asset-context-file"
          label="Asset context CSV"
          layout="centered"
          name="assetContextFile"
          onFileChange={props.onAssetContextFileChange}
          selectedDescription={optionalFileDescription(
            assetContextCheck?.status,
            "CSV header detected.",
          )}
          selectedTone={assetContextReady ? "accepted" : "default"}
          showSelectedFileDescription={false}
        />
        <FileUploadField
          accept=".json,application/json"
          acceptedLabel=".json"
          description="OpenVEX or CycloneDX VEX sidecar."
          emptyIcon={<ShieldCheck aria-hidden="true" className="size-5" />}
          file={props.importWizard.vexFile}
          id="vex-file"
          label="VEX overlay"
          layout="centered"
          name="vexFile"
          onFileChange={props.onVexFileChange}
          selectedDescription={optionalFileDescription(
            vexCheck?.status,
            "JSON parsed.",
          )}
          selectedTone={vexReady ? "accepted" : "default"}
          showSelectedFileDescription={false}
        />
      </div>
      <div className="flex flex-wrap items-center gap-3 rounded-[var(--vpw-radius-lg)] bg-[var(--vpw-bg-panel)] px-4 py-3 text-xs text-[var(--vpw-text-secondary)]">
        <div className="grid min-w-0 flex-[1_1_19rem] gap-1 leading-5">
          <p>
            <strong>Required CSV columns</strong>{" "}
            <code className="font-mono [overflow-wrap:anywhere]">
              target_kind, target_ref, asset_id
            </code>
          </p>
          <p>
            <strong>Optional columns</strong>{" "}
            <code className="font-mono [overflow-wrap:anywhere]">
              owner, business_service, environment, exposure, criticality
            </code>
          </p>
        </div>
        <Button
          onClick={downloadAssetContextCsvTemplate}
          size="sm"
          type="button"
          variant="outline"
        >
          <Download aria-hidden="true" className="size-3.5" />
          Download CSV template
        </Button>
      </div>
      {assetContextCheck?.status === "error" ? (
        <VpwStatusBanner
          title="Asset context file needs attention"
          tone="critical"
        >
          {assetContextCheck.message}
        </VpwStatusBanner>
      ) : null}
      {vexCheck?.status === "error" ? (
        <VpwStatusBanner title="VEX overlay needs attention" tone="critical">
          {vexCheck.message}
        </VpwStatusBanner>
      ) : null}
      {attackContextCheck?.status === "error" ? (
        <VpwStatusBanner title="ATT&CK context needs attention" tone="critical">
          {attackContextCheck.message}
        </VpwStatusBanner>
      ) : null}
      <details className="group rounded-[var(--vpw-radius-lg)] border border-[var(--vpw-border-default)] bg-[var(--vpw-bg-card)]">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-sm font-semibold text-[var(--vpw-text-primary)] [&::-webkit-details-marker]:hidden">
          <span className="inline-flex min-w-0 items-center gap-2">
            <ChevronRight
              aria-hidden="true"
              className="size-4 shrink-0 text-[var(--vpw-text-muted)] transition-transform group-open:rotate-90"
            />
            <span>Advanced provider data and reviewed ATT&CK context</span>
          </span>
        </summary>
        <div className="border-t border-[var(--vpw-border-default)] p-3 sm:p-4">
          <ProviderAttackOptions
            attackSources={props.attackSources}
            importWizard={props.importWizard}
            onAttackMappingFileChange={props.onAttackMappingFileChange}
            onAttackSourceChange={props.onAttackSourceChange}
            onAttackTechniqueMetadataFileChange={
              props.onAttackTechniqueMetadataFileChange
            }
            onLockedProviderDataChange={props.onLockedProviderDataChange}
            onProviderSnapshotFileChange={props.onProviderSnapshotFileChange}
            onUseDemoProviderSnapshot={props.onUseDemoProviderSnapshot}
          />
        </div>
      </details>
    </section>
  )
}

function optionalFileDescription(
  status: ImportReadinessCheck["status"] | undefined,
  successMessage: string,
) {
  if (status === "passed") return successMessage
  if (status === "pending") return "Checking file."
  if (status === "error") return "Needs attention."
  return undefined
}

const ASSET_CONTEXT_CSV_TEMPLATE = `${[
  "target_kind,target_ref,asset_id,owner,business_service,environment,exposure,criticality",
  "IMAGE,example-backend:latest,app-backend,Security Engineering,Core API,production,internal,high",
  "IMAGE,example-frontend:latest,app-frontend,Platform Engineering,Web UI,production,internet,medium",
].join("\n")}\n`

function downloadAssetContextCsvTemplate() {
  const blob = new Blob([ASSET_CONTEXT_CSV_TEMPLATE], {
    type: "text/csv;charset=utf-8",
  })
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = "vpw-asset-context-template.csv"
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}
