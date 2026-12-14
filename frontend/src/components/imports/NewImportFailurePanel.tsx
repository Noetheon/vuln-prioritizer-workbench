import { VpwStatusBanner } from "@/components/vpw"
import { CopyableValue } from "./ImportDiagnosticsDrawerParts"

export function ImportFailurePanel({
  failedImportRunId,
  importError,
}: {
  failedImportRunId: string
  importError: string
}) {
  return (
    <VpwStatusBanner title="Import failed" tone="critical">
      <p className="[overflow-wrap:anywhere]">{importError}</p>
      {failedImportRunId ? (
        <div className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2">
          <span className="vpw-label">Run ID</span>
          <CopyableValue label="Copy run ID" value={failedImportRunId} />
        </div>
      ) : (
        <p>No run ID returned.</p>
      )}
    </VpwStatusBanner>
  )
}
