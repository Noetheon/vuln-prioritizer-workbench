import { Link } from "@/lib/router"
import { ArrowLeft, ArrowRight, Upload } from "lucide-react"
import { Button } from "@/components/ui/button"
import type { StepId } from "./new-import-route-state"

export function WizardFooter({
  continueDisabledReason,
  goBack,
  importLoading,
  onContinue,
  onSubmitClick,
  step,
}: {
  continueDisabledReason: string
  goBack: () => void
  importLoading: boolean
  onContinue: () => void
  onSubmitClick: () => void
  step: StepId
}) {
  const statusDescription = importLoading ? "" : continueDisabledReason
  return (
    <div
      className="imports-command-bar flex shrink-0 flex-col gap-3 border-t border-[var(--vpw-border-default)] bg-[color-mix(in_srgb,var(--vpw-bg-card)_94%,var(--vpw-bg-panel))] px-5 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-6"
      data-step={step}
      data-testid="import-wizard-command-bar"
    >
      <div
        aria-live="polite"
        className="min-w-0 text-sm leading-5 text-[var(--vpw-text-muted)] empty:sr-only"
      >
        {statusDescription}
      </div>
      <div className="flex w-full flex-wrap justify-end gap-2 sm:ml-auto sm:w-auto">
        <Button
          className="sm:min-w-24"
          disabled={step === 1 || importLoading}
          onClick={goBack}
          type="button"
          variant="outline"
        >
          <ArrowLeft aria-hidden="true" data-icon="inline-start" />
          Back
        </Button>
        {step < 4 ? (
          <Button
            className="sm:min-w-32"
            disabled={Boolean(continueDisabledReason)}
            onClick={onContinue}
            type="button"
          >
            Continue
            <ArrowRight aria-hidden="true" data-icon="inline-end" />
          </Button>
        ) : (
          <Button
            aria-busy={importLoading}
            aria-live="polite"
            className="sm:min-w-36"
            disabled={Boolean(continueDisabledReason)}
            onClick={onSubmitClick}
            type="submit"
          >
            <Upload aria-hidden="true" data-icon="inline-start" />
            {importLoading ? "Importing" : "Start import"}
          </Button>
        )}
      </div>
    </div>
  )
}

export function FailureFooter({
  failedImportRunId,
  onBackToFile,
  onOpenDiagnostics,
  onRetry,
  selectedProjectId,
}: {
  failedImportRunId: string
  onBackToFile: () => void
  onOpenDiagnostics: (runId: string) => void
  onRetry: () => void
  selectedProjectId: string
}) {
  return (
    <div
      className="imports-command-bar flex shrink-0 flex-col gap-3 border-t border-[var(--vpw-border-default)] bg-[color-mix(in_srgb,var(--vpw-bg-card)_94%,var(--vpw-bg-panel))] px-5 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-6"
      data-testid="import-wizard-command-bar"
    >
      <div className="flex w-full flex-wrap justify-end gap-2 sm:ml-auto sm:w-auto">
        {!failedImportRunId ? (
          <>
            <Button
              className="sm:min-w-28"
              onClick={onBackToFile}
              type="button"
              variant="outline"
            >
              Back to file
            </Button>
            <Button className="sm:min-w-32" onClick={onRetry} type="submit">
              Retry import
            </Button>
          </>
        ) : (
          <>
            <Button
              className="sm:min-w-28"
              onClick={onBackToFile}
              type="button"
              variant="outline"
            >
              Back to file
            </Button>
            <Button
              className="sm:min-w-36"
              onClick={() => onOpenDiagnostics(failedImportRunId)}
              type="button"
              variant="outline"
            >
              Open diagnostics
            </Button>
            <Button asChild className="sm:min-w-36">
              <Link
                params={{ runId: failedImportRunId }}
                search={{ projectId: selectedProjectId }}
                to="/imports/runs/$runId"
              >
                Open run detail
              </Link>
            </Button>
          </>
        )}
      </div>
    </div>
  )
}
