import "@/styles/policy.css"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { type ReactNode, useEffect, useId, useState } from "react"
import { ProjectsService } from "@/api-client"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  VpwBadge,
  VpwCommandPanel,
  VpwPanel,
  RiskBadge,
} from "@/components/vpw"
import { apiErrorMessage } from "@/lib/app-errors"
import {
  type PolicyFormErrors,
  type PolicyFormState,
  type SlaField,
  type ThresholdField,
  policyFormErrors,
  policyFormFromFields,
  policyFormsEqual,
  policySaveMessage,
  policyUpdateFromForm,
  slaFields,
  slaHoursHint,
} from "@/lib/project-policy-form"
import {
  invalidateProjectScopedWorkbenchQueries,
  workbenchQueryKeys,
} from "@/workbench/workbench-query-keys"

const priorityRows: readonly {
  cvss: ThresholdField
  epss: ThresholdField
  level: SlaField
  rule: string
}[] = [
  {
    cvss: "critical_cvss_threshold",
    epss: "critical_epss_threshold",
    level: "critical",
    rule: "CISA KEV listing or both thresholds met",
  },
  {
    cvss: "high_cvss_threshold",
    epss: "high_epss_threshold",
    level: "high",
    rule: "Either threshold met",
  },
  {
    cvss: "medium_cvss_threshold",
    epss: "medium_epss_threshold",
    level: "medium",
    rule: "Either threshold met",
  },
]

const slaLabels: Record<SlaField, string> = {
  critical: "Critical",
  high: "High",
  low: "Low",
  medium: "Medium",
}

export function ProjectPolicyCard({
  projectId,
  projectName,
}: {
  projectId: string
  projectName?: string
}) {
  const queryClient = useQueryClient()
  const idPrefix = useId()
  const policyQuery = useQuery({
    queryKey: workbenchQueryKeys.projectPolicy(projectId),
    queryFn: ({ signal }) =>
      ProjectsService.readProjectPolicy({ project_id: projectId }, { signal }),
    retry: false,
  })
  const policy = policyQuery.data
  const [form, setForm] = useState<PolicyFormState | null>(null)
  const [reason, setReason] = useState("")
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState("")
  const [error, setError] = useState("")

  useEffect(() => {
    if (policy) setForm(policyFormFromFields(policy))
  }, [policy])

  if (policyQuery.isError) {
    return (
      <PolicyCardFrame>
        <p className="text-sm text-[var(--vpw-red)]" role="alert">
          {apiErrorMessage("Priority policy unavailable", policyQuery.error)}
        </p>
      </PolicyCardFrame>
    )
  }
  if (!policy || !form) {
    return (
      <PolicyCardFrame>
        <p className="text-sm" role="status">
          Loading priority policy…
        </p>
      </PolicyCardFrame>
    )
  }

  const errors: PolicyFormErrors = policyFormErrors(form)
  const saved = policyFormFromFields(policy)
  const defaults = policyFormFromFields(policy.defaults)
  const dirty = !policyFormsEqual(form, saved)
  const invalid = Object.keys(errors).length > 0

  function updateField(field: ThresholdField, value: string) {
    setForm((current) => (current ? { ...current, [field]: value } : current))
    setMessage("")
  }

  function updateSla(field: SlaField, value: string) {
    setForm((current) =>
      current
        ? { ...current, sla: { ...current.sla, [field]: value } }
        : current,
    )
    setMessage("")
  }

  async function save() {
    if (!form) return
    const update = policyUpdateFromForm(form, reason)
    if (!update) return
    setSaving(true)
    setError("")
    setMessage("")
    try {
      const result = await ProjectsService.updateProjectPolicy({
        project_id: projectId,
        projectPolicyUpdate: update,
      })
      setReason("")
      setMessage(policySaveMessage(result))
      queryClient.setQueryData(
        workbenchQueryKeys.projectPolicy(projectId),
        result.policy,
      )
      await invalidateProjectScopedWorkbenchQueries(queryClient, projectId)
    } catch (caught) {
      setError(apiErrorMessage("Policy update failed", caught))
    } finally {
      setSaving(false)
    }
  }

  const changes = [
    ...priorityRows.flatMap((row) =>
      [row.epss, row.cvss].map((field) => ({
        label: `${slaLabels[row.level]} ${field === row.epss ? "EPSS" : "CVSS"}`,
        before: saved[field],
        after: form[field],
      })),
    ),
    ...slaFields.map((field) => ({
      label: `${slaLabels[field]} SLA (h)`,
      before: saved.sla[field],
      after: form.sla[field],
    })),
  ].filter(
    (change) =>
      change.after.trim() === "" ||
      Number(change.after) !== Number(change.before),
  )
  return (
    <PolicyCardFrame>
      <form
        className="policy-layout"
        onSubmit={(event) => {
          event.preventDefault()
          void save()
        }}
      >
        <VpwCommandPanel
          className="policy-rules"
          title={
            <span className="flex flex-wrap items-center gap-3">
              <span>Priority rules</span>
              <VpwBadge tone={policy.is_default ? "neutral" : "info"}>
                {policy.is_default ? "Defaults" : `Version ${policy.version}`}
              </VpwBadge>
              {dirty && <VpwBadge tone="warning">Unsaved changes</VpwBadge>}
            </span>
          }
          actions={
            <Button
              disabled={saving || policyFormsEqual(form, defaults)}
              onClick={() => {
                setForm(defaults)
                setMessage("")
                setError("")
              }}
              type="button"
              variant="outline"
            >
              Use defaults
            </Button>
          }
        >
          <p>
            First matching rule wins. SLA time starts when a finding is first
            seen.
          </p>
          <div className="policy-row policy-head" aria-hidden="true">
            <span>Priority</span>
            <span>Condition</span>
            <span>EPSS · 0–1</span>
            <span>CVSS · 0–10</span>
            <span>SLA · hours</span>
            <span>Duration</span>
          </div>
          {slaFields.map((field) => {
            const row = priorityRows.find((item) => item.level === field)
            const label = slaLabels[field]
            return (
              <fieldset key={field} className="policy-row" aria-label={label}>
                <RiskBadge level={field} />
                <span className="policy-condition">
                  {row?.rule ?? "No higher rule matches"}
                </span>
                {row ? (
                  <>
                    <PolicyNumberField
                      error={errors[row.epss]}
                      id={`${idPrefix}-${row.epss}`}
                      label={`${label} EPSS threshold`}
                      max="1"
                      step="0.01"
                      value={form[row.epss]}
                      onChange={(value) => updateField(row.epss, value)}
                    />
                    <PolicyNumberField
                      error={errors[row.cvss]}
                      id={`${idPrefix}-${row.cvss}`}
                      label={`${label} CVSS threshold`}
                      max="10"
                      step="0.1"
                      value={form[row.cvss]}
                      onChange={(value) => updateField(row.cvss, value)}
                    />
                  </>
                ) : (
                  <>
                    <span className="policy-na">—</span>
                    <span className="policy-na">—</span>
                  </>
                )}
                <PolicyNumberField
                  error={errors[`sla.${field}`]}
                  id={`${idPrefix}-sla-${field}`}
                  label={`${label} SLA hours`}
                  max="8760"
                  step="1"
                  value={form.sla[field]}
                  onChange={(value) => updateSla(field, value)}
                />
                <span className="policy-duration">
                  {slaHoursHint(form.sla[field])}
                </span>
              </fieldset>
            )
          })}
        </VpwCommandPanel>
        <VpwPanel className="policy-review">
          <h2>Review changes</h2>
          {projectName ? (
            <dl className="policy-target">
              <dt>Project</dt>
              <dd>{projectName}</dd>
            </dl>
          ) : null}
          {dirty ? (
            <dl className="policy-diff">
              {changes.map((change) => (
                <div key={change.label}>
                  <dt>{change.label}</dt>
                  <dd>
                    {change.before} → <strong>{change.after || "—"}</strong>
                  </dd>
                </div>
              ))}
            </dl>
          ) : null}
          <div className="grid gap-2">
            <Label htmlFor={`${idPrefix}-reason`}>Reason (optional)</Label>
            <Input
              id={`${idPrefix}-reason`}
              maxLength={500}
              onChange={(event) => setReason(event.target.value)}
              placeholder="Why is the policy changing?"
              value={reason}
            />
          </div>
          {errors.form ? (
            <p className="text-sm text-[var(--vpw-red)]" role="alert">
              {errors.form}
            </p>
          ) : null}
          {error ? (
            <p className="text-sm text-[var(--vpw-red)]" role="alert">
              {error}
            </p>
          ) : null}
          {message ? (
            <p className="text-sm" role="status">
              {message}
            </p>
          ) : null}
          {dirty ? (
            <p className="text-sm text-[var(--vpw-text-secondary)]">
              Saving creates a version and re-evaluates this project. Previous
              decisions keep their original policy.
            </p>
          ) : null}
          <div className="flex flex-wrap gap-2">
            <Button disabled={saving || !dirty || invalid} type="submit">
              {saving ? "Saving…" : "Save and re-evaluate"}
            </Button>
            {dirty && (
              <Button
                disabled={saving}
                type="button"
                variant="outline"
                onClick={() => {
                  setForm(saved)
                  setReason("")
                  setError("")
                  setMessage("")
                }}
              >
                Discard changes
              </Button>
            )}
          </div>
        </VpwPanel>
      </form>
    </PolicyCardFrame>
  )
}

function PolicyCardFrame({ children }: { children: ReactNode }) {
  return (
    <section aria-label="Priority policy" className="policy-editor">
      {children}
    </section>
  )
}

function PolicyNumberField({
  error,
  id,
  label,
  max,
  onChange,
  step,
  value,
}: {
  error?: string
  id: string
  label: string
  max: string
  onChange: (value: string) => void
  step: string
  value: string
}) {
  return (
    <div className="grid gap-1">
      <Label className="policy-label" htmlFor={id}>
        <span className="sr-only">{label.split(" ")[0]} </span>
        {label.substring(label.indexOf(" ") + 1)}
      </Label>
      <Input
        aria-invalid={Boolean(error)}
        aria-describedby={error ? `${id}-error` : undefined}
        id={id}
        inputMode="decimal"
        max={max}
        min="0"
        onChange={(event) => onChange(event.target.value)}
        step={step}
        type="number"
        value={value}
      />
      {error ? (
        <span id={`${id}-error`} className="text-xs text-[var(--vpw-red)]">
          {error}
        </span>
      ) : null}
    </div>
  )
}
