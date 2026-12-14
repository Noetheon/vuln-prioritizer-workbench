import { Check } from "lucide-react"
import { Button } from "@/components/ui/button"
import type { ImportReadinessCheck } from "@/lib/import-format-metadata"
import {
  blockedStepReason,
  checkHasStatus,
  checkPassed,
  type StepId,
  stepLabels,
} from "./new-import-route-state"

export function StepNav({
  currentStep,
  onStepChange,
  readiness,
}: {
  currentStep: StepId
  onStepChange: (step: StepId) => void
  readiness: readonly ImportReadinessCheck[]
}) {
  const canReachStep2 =
    checkPassed(readiness, "project") && checkPassed(readiness, "input-type")
  const parserReady =
    checkPassed(readiness, "parser-preview") ||
    checkHasStatus(readiness, "parser-preview", "warning")
  const canReachStep3 =
    canReachStep2 &&
    checkPassed(readiness, "evidence-file") &&
    checkPassed(readiness, "file-type") &&
    parserReady &&
    !checkHasStatus(readiness, "sbom-target", "missing")
  const canReachStep4 = canReachStep3

  return (
    <ol aria-label="Import steps" className="imports-step-nav__list">
      {stepLabels.map((item) => {
        const reachable =
          item.id === 1 ||
          (item.id === 2 && canReachStep2) ||
          (item.id === 3 && canReachStep3) ||
          (item.id === 4 && canReachStep4)
        const completed = item.id < currentStep
        const reason = blockedStepReason(item.id, canReachStep2, canReachStep3)
        return (
          <li key={item.id}>
            <Button
              aria-current={item.id === currentStep ? "step" : undefined}
              aria-description={reason || item.description}
              aria-label={item.label}
              className="imports-step-nav__button"
              disabled={!reachable}
              onClick={() => onStepChange(item.id)}
              title={reason || item.description}
              type="button"
              variant="ghost"
            >
              <span
                className="imports-step-nav__marker"
                data-completed={completed}
                aria-hidden="true"
              >
                {completed ? <Check className="size-3.5" /> : item.id}
              </span>
              <span>{item.shortLabel}</span>
            </Button>
          </li>
        )
      })}
    </ol>
  )
}
