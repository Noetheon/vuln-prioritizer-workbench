import { nonFileRunLabel } from "@/lib/run-source"
import { Link } from "@/lib/router"
import {
  CircleAlert,
  CheckCircle2,
  ChevronRight,
  FolderOpen,
  UploadCloud,
} from "lucide-react"
import {
  VpwEmptyState,
  VpwPanel,
  VpwSectionHeader,
  VpwStatusBanner,
} from "@/components/vpw"
import {
  failedRunCause,
  formatDateTime,
  importRunTimelineItems,
  runAssetContextUpload,
  runSourceFile,
  runInputUpload,
  runLockedProviderData,
  runProviderSnapshotFile,
  runResultString,
  runVexUpload,
} from "./imports-workbench-model"
import { workflowSummaryLabel } from "@/workbench/workflow-model"
import { CopyableValue } from "./ImportDiagnosticsDrawerParts"
import {
  booleanFromRecord,
  RunDetailRows,
  stringFromRecord,
  timelineDetail,
  timelineTime,
  uploadFilename,
  type RunSourceDetails,
} from "./ImportRunDetailTabShared"

export function OverviewTab({
  inputTypeLabel,
  projectName,
  run,
  summary,
}: RunSourceDetails & { projectName?: string }) {
  const file = runSourceFile(summary)
  const inputUpload = runInputUpload(summary)
  const assetContextUpload = runAssetContextUpload(summary)
  const vexUpload = runVexUpload(summary)
  const attackSource =
    runResultString(summary, "attack_source") ??
    stringFromRecord(inputUpload, "attack_source")
  const lockedProviderData =
    booleanLabel(runLockedProviderData(summary)) ??
    booleanFromRecord(inputUpload, "locked_provider_data") ??
    "Not recorded"
  const timelineItems = importRunTimelineItems(run, summary)
  const runLabel = nonFileRunLabel(summary.input_type) ?? "Import"
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <VpwPanel className="flex flex-col gap-3">
        <VpwSectionHeader title="Source details" />
        <RunDetailRows
          items={[
            { label: "Project", value: projectName ?? summary.project_id },
            {
              label: "Input type",
              value: inputTypeLabel,
            },
            {
              label: "Workflow",
              value: workflowSummaryLabel(summary.workflow ?? run.workflow),
            },
            ...(file ? [{ label: "Original file", value: file }] : []),
            {
              label: "Provider snapshot",
              value: summary.provider_snapshot_id ? (
                <CopyableValue
                  label="Copy provider snapshot ID"
                  value={summary.provider_snapshot_id}
                  visualMask
                />
              ) : (
                "Not recorded"
              ),
            },
            { label: "Started", value: formatDateTime(summary.started_at) },
            { label: "Finished", value: formatDateTime(summary.finished_at) },
            {
              label: "Run ID",
              value: (
                <CopyableValue
                  label="Copy run ID"
                  value={summary.id}
                  visualMask
                />
              ),
            },
          ]}
        />
      </VpwPanel>
      <VpwPanel className="flex flex-col gap-3">
        <VpwSectionHeader title="Context overlays" />
        <RunDetailRows
          items={[
            {
              label: "Asset context",
              value:
                uploadFilename(assetContextUpload) ??
                stringFromRecord(inputUpload, "asset_context_filename") ??
                "None",
            },
            {
              label: "VEX",
              value:
                uploadFilename(vexUpload) ??
                stringFromRecord(inputUpload, "vex_filename") ??
                "None",
            },
            {
              label: "ATT&CK context",
              value:
                attackSource && attackSource !== "none" ? attackSource : "None",
            },
            {
              label: "Provider data",
              value:
                runProviderSnapshotFile(summary) ??
                stringFromRecord(inputUpload, "provider_snapshot_file") ??
                "Live provider data",
            },
            {
              label: "Deterministic replay",
              value: lockedProviderData,
            },
          ]}
        />
      </VpwPanel>
      <VpwPanel className="flex flex-col gap-3">
        <VpwSectionHeader title="What happened" />
        {timelineItems.length > 0 ? (
          <ol className="grid gap-3 text-sm">
            {timelineItems.map((item) => {
              const detail = timelineDetail(item, summary)
              const time = timelineTime(item, summary)
              const label =
                item === "Import started"
                  ? `${runLabel} started`
                  : item === "Import completed"
                    ? `${runLabel} finished`
                    : item === "Findings created or updated"
                      ? "Findings changed"
                      : item
              const hasError =
                item === "Parser diagnostics recorded" ||
                (item === "Import completed" &&
                  ["failed", "cancelled", "completed_with_errors"].includes(
                    summary.status,
                  ))
              const maskTimelineDetail =
                item === "Provider data applied" &&
                Boolean(summary.provider_snapshot_id)
              return (
                <li
                  className="grid grid-cols-[1.5rem_minmax(0,1fr)] items-start gap-x-3 gap-y-1 sm:grid-cols-[1.5rem_minmax(0,1fr)_auto]"
                  key={item}
                >
                  {hasError ? (
                    <CircleAlert
                      aria-hidden="true"
                      className="mt-0.5 size-4 text-[var(--vpw-amber)]"
                    />
                  ) : (
                    <CheckCircle2
                      aria-hidden="true"
                      className="mt-0.5 size-4 text-[var(--vpw-green)]"
                    />
                  )}
                  <span className="min-w-0">
                    <span className="block font-semibold text-[var(--vpw-text-primary)]">
                      {label}
                    </span>
                    {detail ? (
                      <span
                        className="block text-sm [overflow-wrap:anywhere] text-[var(--vpw-text-secondary)]"
                        data-vpw-visual-mask={
                          maskTimelineDetail ? "true" : undefined
                        }
                      >
                        {detail}
                      </span>
                    ) : null}
                  </span>
                  {time ? (
                    <span className="col-start-2 text-sm text-[var(--vpw-text-secondary)] [overflow-wrap:anywhere] sm:col-start-3 sm:max-w-52 sm:text-right">
                      {time}
                    </span>
                  ) : null}
                </li>
              )
            })}
          </ol>
        ) : (
          <VpwEmptyState title="No timeline metadata recorded" />
        )}
      </VpwPanel>
      <VpwPanel className="flex flex-col gap-3">
        <VpwSectionHeader title="Next actions" />
        <div className="grid gap-3">
          {[
            {
              href: "/evidence" as const,
              icon: FolderOpen,
              label: "Inspect evidence",
              search: { projectId: summary.project_id, runId: summary.id },
            },
            {
              href: "/imports/new" as const,
              icon: UploadCloud,
              label: "Import another file",
              search: { projectId: summary.project_id },
            },
          ].map(({ href, icon: Icon, label, search }) => (
            <Link
              className="group flex items-center gap-3 rounded-[var(--vpw-radius-md)] border border-[var(--vpw-border-subtle)] bg-[var(--vpw-bg-card)] px-3 py-3 text-sm transition-colors hover:border-[var(--vpw-border-strong)] hover:bg-[var(--vpw-bg-panel)]"
              key={label}
              search={search}
              to={href}
            >
              <Icon
                aria-hidden="true"
                className="size-4 shrink-0 text-[var(--vpw-text-primary)]"
              />
              <span className="min-w-0 flex-1 font-semibold text-[var(--vpw-text-primary)]">
                {label}
              </span>
              <ChevronRight
                aria-hidden="true"
                className="size-4 shrink-0 text-[var(--vpw-text-muted)] transition-transform group-hover:translate-x-0.5"
              />
            </Link>
          ))}
        </div>
      </VpwPanel>
      {summary.status === "failed" ? (
        <VpwStatusBanner title="Import failed" tone="critical">
          {failedRunCause(run, summary)}
        </VpwStatusBanner>
      ) : null}
    </div>
  )
}

function booleanLabel(value: boolean | null | undefined) {
  if (typeof value !== "boolean") return null
  return value ? "Yes" : "No"
}
