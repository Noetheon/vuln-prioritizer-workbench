import type { Page, Route } from "@playwright/test"
import type {
  AnalysisRunPublic,
  AnalysisRunSummaryPublic,
  AssetCreate,
  AssetPublic,
  AssetUpdate,
  ProjectRiskReductionPublic,
  ProjectGovernanceRollupsPublic,
  ProviderStatusPublic,
  WaiverCreate,
  WaiverPublic,
  WaiverUpdate,
  WorkbenchCapabilitiesPublic,
  WorkbenchSessionPublic,
} from "../src/api-client"

type MockProject = {
  created_at: string
  description: string
  id: string
  name: string
  updated_at: string
}

type MockFinding = {
  asset_id: string
  asset_key: string
  asset_name: string
  business_service: string
  component_id: string | null
  component_name: string
  component_purl: string
  component_version: string
  created_at: string
  cve_id: string
  cvss_base_score: number
  epss: number
  exposure: string
  first_seen_at: string
  id: string
  in_kev: boolean
  last_seen_at: string
  owner: string
  priority: string
  project_id: string
  rationale: string
  recommended_action: string
  risk_score: number
  sla?: { label: string; target_days?: number; target_hours?: number }
  sla_due_at?: string | null
  sla_state?: "overdue" | "due_soon" | "on_track" | null
  status: string
  updated_at: string
  vulnerability_id: string
}

// Keep a mocked response pending until its loading state has been inspected.
// A fixed delay can expire while the test runner is waiting for the browser.
export function holdMockResponse() {
  let resume: () => void
  const ready = new Promise<void>((resolve) => {
    resume = resolve
  })
  return { ready, release: () => resume() }
}

type RouteWorkbenchShellOptions = {
  demoWorkspaceEnabled?: boolean
  capabilities?: WorkbenchCapabilitiesPublic
  capabilitiesError?: boolean
  apiDocsEnabled?: boolean
  apiDocsPath?: string | null
  assets?: AssetPublic[]
  findings?: MockFinding[]
  findingsReady?: Promise<void>
  lifecycleEvents?: Record<string, unknown>[]
  onBulkStatusRequest?: (body: Record<string, unknown>) => void
  onPolicyUpdate?: (body: Record<string, unknown>) => void
  onFindingsRequest?: (url: URL) => void
  providerStatus?: ProviderStatusPublic
  providerStatusReady?: Promise<void>
  providerStatusError?: boolean
  projects?: MockProject[]
  governanceRollups?: ProjectGovernanceRollupsPublic
  runSummaries?: Record<string, AnalysisRunSummaryPublic>
  runs?: AnalysisRunPublic[]
  session?: WorkbenchSessionPublic
  waivers?: WaiverPublic[]
}

export const osvFormatLabel = "OSV-Scanner JSON"

export const mockWorkbenchCapabilities: WorkbenchCapabilitiesPublic = {
  schema_version: "workbench-capabilities.v1",
  import_formats: [
    importCapability("cve-list", "CVE list", "simple", "Simple inputs", [".txt", ".csv"]),
    importCapability("generic-occurrence-csv", "Generic occurrence CSV", "simple", "Simple inputs", [".csv"]),
    importCapability("trivy-json", "Trivy JSON", "scanner", "Scanner exports", [".json"]),
    importCapability("osv-json", osvFormatLabel, "scanner", "Scanner exports", [".json"]),
    importCapability("grype-json", "Grype JSON", "scanner", "Scanner exports", [".json"]),
    importCapability(
      "cyclonedx-json",
      "CycloneDX SBOM JSON",
      "sbom",
      "SBOM / dependency data",
      [".json"],
      {
        contextSupport: "component-vulnerability-context",
        notes: ["plain SBOM-only BOM without vulnerabilities is not sufficient"],
      },
    ),
    importCapability("spdx-json", "SPDX SBOM JSON", "sbom", "SBOM / dependency data", [".json"]),
    importCapability("dependency-check-json", "Dependency-Check JSON", "scanner", "Scanner exports", [".json"]),
    importCapability("github-alerts-json", "GitHub alerts JSON", "scanner", "Scanner exports", [".json"]),
    importCapability(
      "nessus-xml",
      "Nessus XML",
      "network",
      "Network scanner exports",
      [".nessus", ".xml"],
      {
        notes: ["Parsed locally from supplied exports; Workbench does not scan networks."],
      },
    ),
    importCapability(
      "openvas-xml",
      "OpenVAS XML",
      "network",
      "Network scanner exports",
      [".xml"],
      {
        notes: ["Parsed locally from supplied exports; Workbench does not scan networks."],
      },
    ),
  ],
  report_formats: [
    reportCapability("markdown", "Markdown", "Technical Markdown Report", "Generate Markdown", "technical-report.md", "technical-markdown", "text/markdown; charset=utf-8"),
    reportCapability("html", "HTML", "Executive HTML Report", "Generate executive HTML", "executive-report.html", "executive-html", "text/html; charset=utf-8"),
    reportCapability("json", "JSON", "JSON Findings Export", "Export analysis JSON", "analysis-result.json", "analysis-json", "application/json"),
    reportCapability("csv", "CSV", "CSV Findings Export", "Export CSV findings", "findings.csv", "findings-csv", "text/csv; charset=utf-8"),
    reportCapability("zip", "Evidence ZIP", "Evidence ZIP Bundle", "Build evidence ZIP", "evidence-bundle.zip", "evidence-bundle", "application/zip"),
    reportCapability("attack-navigator", "ATT&CK Navigator", "ATT&CK Navigator Layer", "Export Navigator", "attack-navigator-layer.json", "attack-navigator", "application/json"),
    reportCapability("sarif", "SARIF", "SARIF Export", "Export SARIF", "results.sarif", "sarif-results", "application/sarif+json"),
    reportCapability("openvex", "OpenVEX", "OpenVEX Export", "Export OpenVEX", "openvex.json", "openvex-json", "application/vnd.openvex+json; charset=utf-8"),
    reportCapability("cyclonedx-vex", "CycloneDX VEX", "CycloneDX VEX Export", "Export CycloneDX VEX", "vex.cdx.json", "cyclonedx-vex-json", "application/vnd.cyclonedx+json; charset=utf-8"),
  ],
  upload_policy: {
    import_request_overhead_bytes: 65536,
    max_request_body_bytes: 2 * 1024 * 1024,
    max_upload_bytes: 25 * 1024 * 1024,
  },
  sidecar_uploads: [
    {
      accepted_mime_types: ["text/csv"],
      description: "Optional CSV overlay with asset context.",
      extensions: [".csv"],
      form_field: "asset_context_file",
      id: "asset-context",
      label: "Asset context CSV",
    },
    {
      accepted_mime_types: ["application/json"],
      description: "Optional VEX/OpenVEX statements.",
      extensions: [".json"],
      form_field: "vex_file",
      id: "vex",
      label: "VEX JSON",
    },
  ],
  attack_sources: [
    {
      detail: "Do not enrich this import with ATT&CK mappings.",
      label: "No ATT&CK mapping",
      value: "none",
    },
    {
      detail: "Use a reviewed CTID JSON mapping file.",
      label: "CTID JSON",
      requires_mapping_file: true,
      supports_technique_metadata_file: true,
      value: "ctid-json",
    },
    {
      detail: "Use a reviewed local curated mapping file.",
      label: "Local curated",
      requires_mapping_file: true,
      supports_technique_metadata_file: true,
      value: "local-curated",
    },
  ],
}

function importCapability(
  inputType: string,
  label: string,
  category: string,
  categoryLabel: string,
  extensions: string[],
  options: {
    contextSupport?: string
    notes?: string[]
  } = {},
): NonNullable<WorkbenchCapabilitiesPublic["import_formats"]>[number] {
  return {
    accepted_mime_types: extensions.includes(".json")
      ? ["application/json"]
      : extensions.includes(".xml") || extensions.includes(".nessus")
        ? ["application/xml", "text/xml"]
        : ["text/plain", "text/csv"],
    best_for: `${label} evidence.`,
    category,
    category_label: categoryLabel,
    context_support: options.contextSupport ?? "component-context",
    example_snippet: label,
    expected_shape: `${label} runtime evidence.`,
    extensions,
    input_type: inputType,
    label,
    minimum_fields: [inputType === "cve-list" ? "CVE identifier" : "vulnerability records"],
    notes: options.notes ?? [],
    optional_fields: [],
    short_description: `${label} import evidence.`,
  }
}

function reportCapability(
  format: string,
  label: string,
  title: string,
  actionLabel: string,
  filename: string,
  kind: string,
  contentType: string,
): NonNullable<WorkbenchCapabilitiesPublic["report_formats"]>[number] {
  return {
    action_label: actionLabel,
    audience: "Workbench",
    content_type: contentType,
    detail: `${title} artifact.`,
    filename,
    format,
    kind,
    label,
    title,
  }
}

export const mockProject: MockProject = {
  created_at: "2025-01-01T00:00:00Z",
  description: "Critical payment processing workloads.",
  id: "project-1",
  name: "Payments Platform",
  updated_at: "2025-01-02T00:00:00Z",
}

export const mockFinding: MockFinding = {
  asset_id: "asset-1",
  asset_key: "build-host-1",
  asset_name: "build-host-1",
  business_service: "payments",
  component_id: null,
  component_name: "xz",
  component_purl: "pkg:apk/alpine/xz@5.6.0-r0",
  component_version: "5.6.0",
  created_at: "2025-01-01T00:00:00Z",
  cve_id: "CVE-2024-3094",
  cvss_base_score: 10,
  epss: 0.92,
  exposure: "internet-facing",
  first_seen_at: "2025-01-01T00:00:00Z",
  id: "finding-1",
  in_kev: true,
  last_seen_at: "2025-01-02T00:00:00Z",
  owner: "platform",
  priority: "critical",
  project_id: mockProject.id,
  rationale: "Known exploited dependency in a critical runtime.",
  recommended_action: "Patch xz.",
  risk_score: 9.8,
  status: "open",
  updated_at: "2025-01-02T00:00:00Z",
  vulnerability_id: "CVE-2024-3094",
}

export const mockAsset: AssetPublic = {
  asset_key: "build-host-1",
  business_service: "payments",
  created_at: "2025-01-01T00:00:00Z",
  criticality: "critical",
  environment: "production",
  exposure: "internet-facing",
  finding_count: 1,
  id: "asset-1",
  name: "build-host-1",
  owner: "platform",
  project_id: mockProject.id,
  rescore_needed: true,
  target_ref: "host:build-host-1",
  updated_at: "2025-01-02T00:00:00Z",
}

export const mockWaiver: WaiverPublic = {
  approval_ref: "CAB-2026-014",
  asset_id: null,
  asset_key: "build-host-1",
  created_at: "2025-01-02T00:00:00Z",
  cve_id: "CVE-2024-3094",
  days_remaining: 14,
  expires_at: "2026-06-01",
  finding_id: mockFinding.id,
  id: "waiver-1",
  matched_findings: 1,
  owner: "risk-owner",
  project_id: mockProject.id,
  reason: "Temporary accepted risk while patch validation completes.",
  review_at: "2026-05-20",
  service: "payments",
  status: "active",
  ticket_url: null,
  updated_at: "2025-01-02T00:00:00Z",
}

export async function routeWorkbenchShell(
  page: Page,
  options: RouteWorkbenchShellOptions = {},
) {
  const projects = options.projects ?? []
  let assets = [...(options.assets ?? [])]
  let waivers = [...(options.waivers ?? [])]
  const findings = options.findings ?? []
  const runs = options.runs ?? []
  const runSummaries = options.runSummaries ?? {}
  const demoWorkspaceEnabled = options.demoWorkspaceEnabled ?? false
  const capabilities = options.capabilities ?? mockWorkbenchCapabilities
  const capabilitiesError = options.capabilitiesError ?? false
  const apiDocsEnabled = options.apiDocsEnabled ?? true
  const apiDocsPath = options.apiDocsPath ?? "/docs"
  const onFindingsRequest = options.onFindingsRequest
  const lifecycleEvents = options.lifecycleEvents ?? []
  const providerStatus = options.providerStatus ?? {
    status: "ok",
    snapshot_mode: "demo",
    stale_after_hours: 72,
    import_provider_mode: "live",
    cache_age_seconds: 0,
    last_sync: "2025-04-30T10:00:00Z",
    warnings: [],
    snapshot: {
      id: "demo",
      mode: "demo",
      missing: false,
      selected_sources: ["epss", "kev"],
    },
    sources: [],
  }
  const providerStatusError = options.providerStatusError ?? false
  const governanceRollups = options.governanceRollups
  await page.route("**/api/v1/workbench/status", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        app: "Vuln Prioritizer Workbench",
        status: "ready",
        schema_version: "workbench-status.v1",
        core_package: "app.domain.engine",
        core_version: "demo",
        environment: "local",
        runtime_mode: "local-single-user",
        database_status: "ready",
        schema_status: "ready",
        demo_workspace_enabled: demoWorkspaceEnabled,
        alembic_head: "20260608_0002",
        worker_status: "ready",
        worker_last_seen_at: "2026-06-08T10:00:00Z",
        api_docs_enabled: apiDocsEnabled,
        api_docs_path: apiDocsPath,
      }),
    }),
  )
  const session: WorkbenchSessionPublic = options.session ?? {
    auth_mode: "local",
    display_name: "Local Workbench",
    logout_url: null,
    user: "local@workbench.test",
    user_id: "00000000-0000-5000-8000-000000000001",
  }
  await page.route("**/api/v1/workbench/session", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify(session),
    }),
  )
  await page.route("**/api/v1/workbench/capabilities", (route) => {
    if (capabilitiesError) {
      return route.fulfill({
        contentType: "application/json",
        status: 503,
        body: JSON.stringify({ detail: "Capabilities unavailable" }),
      })
    }
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify(capabilities),
    })
  })
  await page.route("**/api/v1/workbench/demo", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        enabled: demoWorkspaceEnabled,
        seeded: false,
        project_id: null,
        project_name: null,
        latest_run_id: null,
        finding_count: 0,
        asset_count: 0,
        report_count: 0,
        waiver_count: 0,
        message: demoWorkspaceEnabled
          ? "Demo workspace is available."
          : "Demo workspace can be enabled with DEMO_WORKSPACE_ENABLED=true in local mode.",
      }),
    }),
  )
  await page.route("**/api/v1/providers/status", async (route) => {
    if (options.providerStatusReady) await options.providerStatusReady
    if (providerStatusError) {
      return route.fulfill({
        contentType: "application/json",
        status: 503,
        body: JSON.stringify({ detail: "Provider status unavailable" }),
      })
    }
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify(providerStatus),
    })
  })
  await page.route("**/api/v1/utils/health-check/", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ status: "ok" }),
    }),
  )
  await page.route("**/api/v1/findings/*/explain", (route) => {
    const findingId = route.request().url().split("/findings/")[1].split("/")[0]
    const finding = findings.find((item) => item.id === findingId)
    if (!finding) {
      return route.fulfill({
        contentType: "application/json",
        status: 404,
        body: JSON.stringify({ detail: "Finding not found" }),
      })
    }
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        cve_id: finding.cve_id,
        finding_id: finding.id,
        priority: finding.priority,
        priority_rank: 0,
        project_id: finding.project_id,
        rationale: finding.rationale,
        recommended_action: finding.recommended_action,
        risk_score: finding.risk_score,
      }),
    })
  })
  await page.route("**/api/v1/findings/*", (route) => {
    const findingId = route.request().url().split("/findings/")[1].split("?")[0]
    const finding = findings.find((item) => item.id === findingId)
    if (!finding) {
      return route.fulfill({
        contentType: "application/json",
        status: 404,
        body: JSON.stringify({ detail: "Finding not found" }),
      })
    }
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        ...finding,
        attack_context: {
          confidence: "medium",
          defensive_note:
            "Validate detection coverage for public-facing exploitation attempts; this context is defensive and does not prove compromise.",
          mapped: true,
          review_status: "reviewed",
          source: "local-curated",
          tactics: ["Initial Access"],
          technique_ids: ["T1190"],
          techniques: [
            {
              confidence: "medium",
              defensive_note:
                "Review edge request telemetry and package integrity alerts.",
              name: "Exploit Public-Facing Application",
              rationale:
                "The finding affects an internet-facing service and is useful for defensive coverage planning.",
              review_status: "reviewed",
              source: "local-curated",
              tactics: ["Initial Access"],
              technique_id: "T1190",
              url: null,
            },
          ],
        },
        occurrences: [
          {
            analysis_run_id: "run-1",
            asset_business_service: finding.business_service,
            asset_exposure: finding.exposure,
            asset_owner: finding.owner,
            component_name: finding.component_name,
            component_version: finding.component_version,
            created_at: finding.first_seen_at,
            id: `${finding.id}-occurrence-1`,
            purl: finding.component_purl,
            raw_reference: finding.asset_name,
            raw_severity: "critical",
            scanner: "imported evidence",
            source: "generic-occurrence-csv",
            source_format: "generic-occurrence-csv",
            source_record_id: "row-1",
            target_kind: "host",
            target_ref: finding.asset_name,
          },
        ],
      }),
    })
  })
  await page.route("**/api/v1/projects/", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: projects, count: projects.length }),
    }),
  )
  await page.route("**/api/v1/projects/*/evaluations?*", (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: [], count: 0 }) }))
  await page.route("**/api/v1/findings/*/decision-revisions?*", (route) => route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: [], count: 0 }) }))
  await page.route("**/api/v1/findings/*/lifecycle-events?*", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        data: lifecycleEvents,
        count: lifecycleEvents.length,
      }),
    }),
  )
  await page.route("**/api/v1/projects/*/findings/status", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>
    options.onBulkStatusRequest?.(body)
    const ids = Array.isArray(body.finding_ids) ? body.finding_ids : []
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        status: body.status,
        updated_count: ids.length,
        updated_ids: ids,
        skipped: [],
      }),
    })
  })
  await page.route("**/api/v1/projects/?*", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ data: projects, count: projects.length }),
    }),
  )
  for (const project of projects) {
    const policyDefaults = {
      critical_cvss_threshold: 7,
      critical_epss_threshold: 0.7,
      high_cvss_threshold: 9,
      high_epss_threshold: 0.4,
      medium_cvss_threshold: 7,
      medium_epss_threshold: 0.1,
      sla_hours: { critical: 24, high: 168, low: 2160, medium: 720 },
    }
    let policy: Record<string, unknown> = {
      ...policyDefaults,
      defaults: policyDefaults,
      is_default: true,
      project_id: project.id,
      version: 0,
    }
    await page.route(`**/api/v1/projects/${project.id}/policy`, (route) => {
      if (route.request().method() === "PUT") {
        const { reason: _reason, reevaluate: _reevaluate, ...fields } = route
          .request()
          .postDataJSON() as Record<string, unknown>
        options.onPolicyUpdate?.(fields)
        policy = {
          ...policy,
          ...fields,
          is_default: false,
          version: Number(policy.version) + 1,
        }
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            changed: true,
            evaluation_run_id: "run-policy-1",
            policy,
          }),
        })
      }
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(policy),
      })
    })
    const projectRuns = runs.filter((run) => run.project_id === project.id)
    const projectSummary = {
      counts_by_priority: { critical: findings.length },
      counts_by_status: { open: findings.length },
      cvss_known_count: findings.length,
      epss_hits: findings.filter((finding) => finding.epss > 0).length,
      finding_count: findings.length,
      kev_hits: findings.filter((finding) => finding.in_kev).length,
      latest_run_id: projectRuns[0]?.id ?? null,
      latest_run_status: projectRuns[0]?.status ?? null,
      latest_run_summary: {},
      open_finding_count: findings.length,
      project_id: project.id,
      provider_degraded: false,
    }
    await page.route(`**/api/v1/projects/${project.id}/summary`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(projectSummary),
      }),
    )
    await page.route(`**/api/v1/projects/${project.id}/dashboard`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({
          findings: {
            remediation_queue: { data: findings, count: findings.length },
            signal_counts: {
              high_epss: findings.filter((finding) => finding.epss >= 0.7).length,
              internet_facing_criticals: findings.filter(
                (finding) =>
                  finding.priority === "critical" &&
                  finding.exposure === "internet-facing",
              ).length,
              epss_buckets: {
                low: findings.filter(
                  (finding) => finding.epss >= 0 && finding.epss <= 0.25,
                ).length,
                medium: findings.filter(
                  (finding) => finding.epss >= 0.25 && finding.epss <= 0.5,
                ).length,
                high: findings.filter(
                  (finding) => finding.epss >= 0.5 && finding.epss <= 0.7,
                ).length,
                critical: findings.filter((finding) => finding.epss >= 0.7)
                  .length,
              },
            },
          },
          generated_at: "2025-01-02T00:00:00Z",
          governance: {
            assets: [],
            environments: [],
            generated_at: "2025-01-02T00:00:00Z",
            owners: [],
            project_id: project.id,
            services: [],
            top_assets_by_risk: [],
            top_services_by_risk: [],
          },
          project_id: project.id,
          risk_reduction: mockRiskReduction(findings),
          runs: { data: projectRuns, count: projectRuns.length },
          summary: projectSummary,
        }),
      }),
    )
    await page.route(`**/api/v1/projects/${project.id}/runs/`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({ data: projectRuns, count: projectRuns.length }),
      }),
    )
    await page.route(`**/api/v1/projects/${project.id}/runs/?*`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({ data: projectRuns, count: projectRuns.length }),
      }),
    )
    await page.route(`**/api/v1/projects/${project.id}/onboarding`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({
          asset_count: 1,
          assets_with_context: 1,
          complete: true,
          finding_count: findings.length,
          import_count: 1,
          project_id: project.id,
          report_count: 1,
        }),
      }),
    )
    await page.route(`**/api/v1/projects/${project.id}/reports`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({ data: [], count: 0 }),
      }),
    )
    await page.route(
      `**/api/v1/projects/${project.id}/governance/rollups/`,
      (route) =>
        route.fulfill({
          contentType: "application/json",
          body: JSON.stringify(
            governanceRollups ?? emptyGovernanceRollups(project.id, waivers),
          ),
        }),
    )
    await page.route(
      `**/api/v1/projects/${project.id}/governance/rollups/?*`,
      (route) =>
        route.fulfill({
          contentType: "application/json",
          body: JSON.stringify(
            governanceRollups ?? emptyGovernanceRollups(project.id, waivers),
          ),
        }),
    )
    await page.route(
      `**/api/v1/projects/${project.id}/waivers/`,
      async (route) => {
        if (route.request().method() === "POST") {
          const payload = route.request().postDataJSON() as WaiverCreate
          const nextWaiver = {
            approval_ref: payload.approval_ref ?? null,
            asset_id: payload.asset_id ?? null,
            asset_key: payload.asset_key ?? null,
            created_at: "2025-01-03T00:00:00Z",
            cve_id: payload.cve_id ?? null,
            days_remaining: 30,
            expires_at: payload.expires_at ?? "2026-06-01",
            finding_id: payload.finding_id ?? null,
            id: `waiver-${waivers.length + 1}`,
            matched_findings: 1,
            owner: payload.owner ?? "risk-owner",
            project_id: project.id,
            reason: payload.reason ?? "Accepted risk.",
            review_at: payload.review_at ?? null,
            service: payload.service ?? null,
            status: "active",
            ticket_url: payload.ticket_url ?? null,
            updated_at: "2025-01-03T00:00:00Z",
          } satisfies WaiverPublic
          waivers = [...waivers, nextWaiver]
          return route.fulfill({
            contentType: "application/json",
            body: JSON.stringify(nextWaiver),
          })
        }
        return fulfillWaivers(route, waivers, project.id)
      },
    )
    await page.route(
      `**/api/v1/projects/${project.id}/waivers/?*`,
      (route) => fulfillWaivers(route, waivers, project.id),
    )
    await page.route(
      `**/api/v1/projects/${project.id}/assets/import`,
      async (route) => {
        const importedAsset = {
          asset_key: "imported-host-1",
          business_service: "imported-service",
          created_at: "2025-01-03T00:00:00Z",
          criticality: "medium",
          environment: "staging",
          exposure: "internal",
          finding_count: 0,
          id: `asset-${assets.length + 1}`,
          name: "imported-host-1",
          owner: "imported-owner",
          project_id: project.id,
          rescore_needed: false,
          target_ref: "host:imported-host-1",
          updated_at: "2025-01-03T00:00:00Z",
        } satisfies AssetPublic
        if (!assets.some((asset) => asset.asset_key === importedAsset.asset_key)) {
          assets = [...assets, importedAsset]
        }
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({
            asset_keys: [importedAsset.asset_key],
            created_assets: 1,
            imported_assets: 1,
            loaded_rows: 1,
            project_id: project.id,
            rescore_needed_findings: 0,
            skipped_rows: 0,
            total_rows: 1,
            unchanged_assets: 0,
            updated_assets: 0,
            warnings: [],
          }),
        })
      },
    )
    await page.route(
      `**/api/v1/projects/${project.id}/assets/`,
      async (route) => {
        if (route.request().method() === "POST") {
          const payload = route.request().postDataJSON() as AssetCreate
          const timestamp = "2025-01-03T00:00:00Z"
          const existing = assets.find(
            (asset) =>
              asset.project_id === project.id &&
              asset.asset_key === payload.asset_key,
          )
          const nextAsset = {
            asset_key: payload.asset_key,
            business_service: payload.business_service ?? null,
            created_at: existing?.created_at ?? timestamp,
            criticality: payload.criticality ?? "unknown",
            environment: payload.environment ?? "unknown",
            exposure: payload.exposure ?? "unknown",
            finding_count: existing?.finding_count ?? 0,
            id: existing?.id ?? `asset-${assets.length + 1}`,
            name: payload.name,
            owner: payload.owner ?? null,
            project_id: project.id,
            rescore_needed: existing?.rescore_needed ?? false,
            target_ref: payload.target_ref ?? null,
            updated_at: timestamp,
          } satisfies AssetPublic
          assets = existing
            ? assets.map((asset) =>
                asset.id === existing.id ? nextAsset : asset,
              )
            : [...assets, nextAsset]
          return route.fulfill({
            contentType: "application/json",
            body: JSON.stringify(nextAsset),
          })
        }
        return fulfillAssets(route, assets, project.id)
      },
    )
    await page.route(
      `**/api/v1/projects/${project.id}/assets/?*`,
      (route) => fulfillAssets(route, assets, project.id),
    )
    await page.route(
      `**/api/v1/projects/${project.id}/findings/?*`,
      async (route) => {
        const url = new URL(route.request().url())
        onFindingsRequest?.(url)
        if (options.findingsReady) await options.findingsReady
        const result = mockFindingsPage(findings, url)
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify(result),
        })
      },
    )
  }
  for (const run of runs) {
    await page.route(`**/api/v1/runs/${run.id}`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(run),
      }),
    )
    await page.route(`**/api/v1/runs/${run.id}/summary`, (route) =>
      route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(runSummaries[run.id] ?? runSummaryFromRun(run)),
      }),
    )
  }
  await page.route("**/api/v1/assets/**", async (route) => {
    const url = new URL(route.request().url())
    const assetId = url.pathname.split("/assets/")[1]?.split("/")[0]
    const existing = assets.find((asset) => asset.id === assetId)
    if (!assetId || !existing) {
      return route.fulfill({
        contentType: "application/json",
        status: 404,
        body: JSON.stringify({ detail: "Asset not found" }),
      })
    }
    if (url.pathname.endsWith("/recalculate")) {
      const nextAsset = { ...existing, rescore_needed: false }
      assets = assets.map((asset) =>
        asset.id === assetId ? nextAsset : asset,
      )
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({
          asset_id: existing.id,
          asset_key: existing.asset_key,
          cleared_rescore_flags: existing.finding_count ?? 0,
          operational_scores: [],
          recalculated_findings: existing.finding_count ?? 0,
          rescore_needed: false,
        }),
      })
    }
    if (route.request().method() === "PATCH") {
      const payload = route.request().postDataJSON() as AssetUpdate
      const nextAsset = {
        ...existing,
        asset_key: payload.asset_key ?? existing.asset_key,
        business_service:
          payload.business_service === undefined
            ? existing.business_service
            : payload.business_service,
        criticality: payload.criticality ?? existing.criticality,
        environment: payload.environment ?? existing.environment,
        exposure: payload.exposure ?? existing.exposure,
        name: payload.name ?? existing.name,
        owner: payload.owner === undefined ? existing.owner : payload.owner,
        rescore_needed: true,
        target_ref:
          payload.target_ref === undefined
            ? existing.target_ref
            : payload.target_ref,
        updated_at: "2025-01-03T00:00:00Z",
      } satisfies AssetPublic
      assets = assets.map((asset) =>
        asset.id === assetId ? nextAsset : asset,
      )
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(nextAsset),
      })
    }
    return route.fallback()
  })
  await page.route("**/api/v1/waivers/**", async (route) => {
    const url = new URL(route.request().url())
    const waiverId = url.pathname.split("/waivers/")[1]?.split("/")[0]
    const existing = waivers.find((waiver) => waiver.id === waiverId)
    if (!waiverId || !existing) {
      return route.fulfill({
        contentType: "application/json",
        status: 404,
        body: JSON.stringify({ detail: "Waiver not found" }),
      })
    }
    if (url.pathname.endsWith("/expire")) {
      const expired = {
        ...existing,
        days_remaining: -1,
        status: "expired",
        updated_at: "2025-01-04T00:00:00Z",
      } satisfies WaiverPublic
      waivers = waivers.map((waiver) =>
        waiver.id === waiverId ? expired : waiver,
      )
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(expired),
      })
    }
    if (route.request().method() === "PATCH") {
      const payload = route.request().postDataJSON() as WaiverUpdate
      const updated = {
        ...existing,
        approval_ref:
          payload.approval_ref === undefined
            ? existing.approval_ref
            : payload.approval_ref,
        asset_id:
          payload.asset_id === undefined ? existing.asset_id : payload.asset_id,
        asset_key:
          payload.asset_key === undefined
            ? existing.asset_key
            : payload.asset_key,
        cve_id: payload.cve_id === undefined ? existing.cve_id : payload.cve_id,
        expires_at: payload.expires_at ?? existing.expires_at,
        finding_id:
          payload.finding_id === undefined
            ? existing.finding_id
            : payload.finding_id,
        owner: payload.owner ?? existing.owner,
        reason: payload.reason ?? existing.reason,
        review_at:
          payload.review_at === undefined
            ? existing.review_at
            : payload.review_at,
        service:
          payload.service === undefined ? existing.service : payload.service,
        ticket_url:
          payload.ticket_url === undefined
            ? existing.ticket_url
            : payload.ticket_url,
        updated_at: "2025-01-04T00:00:00Z",
      } satisfies WaiverPublic
      waivers = waivers.map((waiver) =>
        waiver.id === waiverId ? updated : waiver,
      )
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(updated),
      })
    }
    return route.fallback()
  })
}

function mockRiskReduction(findings: MockFinding[]): ProjectRiskReductionPublic {
  const actionable = findings.filter(
    (finding) =>
      ["open", "in_review", "remediating"].includes(finding.status) &&
      finding.risk_score > 0,
  )
  const currentRisk = actionable.reduce(
    (total, finding) => total + finding.risk_score,
    0,
  )
  const opportunities = actionable.slice(0, 5).map((finding) => ({
    affected_assets: [finding.asset_name || finding.asset_key].filter(Boolean),
    business_services: [finding.business_service].filter(Boolean),
    component: finding.component_version
      ? `${finding.component_name} ${finding.component_version}`
      : finding.component_name,
    cve_id: finding.cve_id,
    expected_reduction: finding.risk_score,
    finding_count: 1,
    id: `${finding.cve_id}-${finding.id}`,
    in_kev: finding.in_kev,
    label: `${finding.cve_id} on ${finding.component_name}`,
    max_cvss: finding.cvss_base_score,
    max_epss: finding.epss,
    owners: [finding.owner].filter(Boolean),
    recommended_action: finding.recommended_action,
    finding_ids: [finding.id],
    residual_after: Math.max(currentRisk - finding.risk_score, 0),
    search_query: finding.cve_id,
  }))
  const first = opportunities[0]
  const firstThreeReduction = opportunities
    .slice(0, 3)
    .reduce((total, opportunity) => total + (opportunity.expected_reduction ?? 0), 0)
  const displayedReduction = opportunities.reduce(
    (total, opportunity) => total + (opportunity.expected_reduction ?? 0),
    0,
  )
  const currentIndex =
    actionable.length > 0 ? Math.min(currentRisk / actionable.length, 100) : 0
  const historyFactors = [1.16, 1.13, 1.1, 1.07, 1.04, 1.02, 1]
  const history = historyFactors.map((factor, index) => {
    const finishedAt = new Date("2025-01-02T12:00:00Z")
    finishedAt.setUTCDate(finishedAt.getUTCDate() - (historyFactors.length - 1 - index) * 14)
    return {
      finished_at: finishedAt.toISOString(),
      risk_index: Math.round(Math.min(currentIndex * factor, 100) * 10) / 10,
      run_id: `00000000-0000-4000-8000-00000000a10${index}`,
    }
  })
  return {
    actionable_finding_count: actionable.length,
    current_actionable_risk: currentRisk,
    governance_debt_risk: findings
      .filter((finding) => finding.status === "accepted")
      .reduce((total, finding) => total + finding.risk_score, 0),
    largest_driver: first
      ? {
          critical_count: first.in_kev ? 1 : 0,
          dimension: "service",
          finding_count: 1,
          high_count: 0,
          kev_count: first.in_kev ? 1 : 0,
          label: first.business_services?.[0] ?? "Unassigned",
          risk_score_total: first.expected_reduction,
        }
      : null,
    methodology:
      "Simulates score reduction by removing open actionable findings when their remediation opportunity is completed.",
    residual_steps: [
      { label: "Current", reduction: 0, risk_score: currentRisk },
      {
        label: "After top 1",
        reduction: first?.expected_reduction ?? 0,
        risk_score: Math.max(currentRisk - (first?.expected_reduction ?? 0), 0),
      },
      {
        label: "After top 3",
        reduction: firstThreeReduction,
        risk_score: Math.max(currentRisk - firstThreeReduction, 0),
      },
      {
        label: "Remaining",
        reduction: displayedReduction,
        risk_score: Math.max(currentRisk - displayedReduction, 0),
      },
    ],
    history,
    top_opportunities: opportunities,
  }
}

function fulfillAssets(route: Route, assets: AssetPublic[], projectId: string) {
  const url = new URL(route.request().url())
  const owner = url.searchParams.get("owner")?.trim().toLowerCase()
  const service = url.searchParams.get("service")?.trim().toLowerCase()
  const data = assets.filter((asset) => {
    if (asset.project_id !== projectId) return false
    if (owner && !String(asset.owner ?? "").toLowerCase().includes(owner)) {
      return false
    }
    if (
      service &&
      !String(asset.business_service ?? "").toLowerCase().includes(service)
    ) {
      return false
    }
    return true
  })
  return route.fulfill({
    contentType: "application/json",
    body: JSON.stringify({ data, count: data.length }),
  })
}

function fulfillWaivers(
  route: Route,
  waivers: WaiverPublic[],
  projectId: string,
) {
  const data = waivers.filter((waiver) => waiver.project_id === projectId)
  return route.fulfill({
    contentType: "application/json",
    body: JSON.stringify({ data, count: data.length }),
  })
}

function emptyGovernanceRollups(
  projectId: string,
  waivers: WaiverPublic[],
): ProjectGovernanceRollupsPublic {
  const projectWaivers = waivers.filter((waiver) => waiver.project_id === projectId)
  return {
    assets: [],
    environments: [],
    generated_at: "2025-01-02T00:00:00Z",
    owners: [],
    project_id: projectId,
    services: [],
    top_assets_by_risk: [],
    top_services_by_risk: [],
    waiver_debt: {
      accepted_finding_count: projectWaivers.reduce(
        (total, waiver) => total + (waiver.matched_findings ?? 0),
        0,
      ),
      active_count: projectWaivers.filter((waiver) => waiver.status === "active")
        .length,
      expired_count: projectWaivers.filter(
        (waiver) => waiver.status === "expired",
      ).length,
      expiring_soon_count: projectWaivers.filter(
        (waiver) =>
          waiver.status !== "expired" &&
          waiver.days_remaining !== null &&
          waiver.days_remaining !== undefined &&
          waiver.days_remaining <= 30,
      ).length,
      items: [],
      matched_finding_count: projectWaivers.reduce(
        (total, waiver) => total + (waiver.matched_findings ?? 0),
        0,
      ),
      review_due_count: projectWaivers.filter(
        (waiver) => waiver.status === "review_due",
      ).length,
      waiver_count: projectWaivers.length,
    },
  }
}

function runSummaryFromRun(run: AnalysisRunPublic): AnalysisRunSummaryPublic {
  return {
    created_findings: 0,
    filename: run.filename ?? null,
    finding_count: 0,
    finished_at: run.finished_at ?? null,
    id: run.id,
    ignored_lines: 0,
    input_type: run.input_type,
    parse_errors: [],
    project_id: run.project_id,
    provider_degraded: false,
    provider_snapshot_id: run.provider_snapshot_id,
    started_at: run.started_at ?? "2025-01-01T00:00:00Z",
    status: run.status ?? "pending",
    updated_findings: 0,
    uploads: run.uploads,
  }
}

function numericParam(url: URL, key: string) {
  const value = url.searchParams.get(key)
  if (!value) return null
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
}

function boolParam(url: URL, key: string) {
  const value = url.searchParams.get(key)
  if (value === "true") return true
  if (value === "false") return false
  return null
}

function compareNumber(
  a: number | null | undefined,
  b: number | null | undefined,
  direction: string,
) {
  const aValue = a ?? Number.NEGATIVE_INFINITY
  const bValue = b ?? Number.NEGATIVE_INFINITY
  return direction === "asc" ? aValue - bValue : bValue - aValue
}

function compareText(
  a: string | null | undefined,
  b: string | null | undefined,
  direction: string,
) {
  const compared = String(a ?? "").localeCompare(String(b ?? ""), undefined, {
    numeric: true,
    sensitivity: "base",
  })
  return direction === "asc" ? compared : -compared
}

function mockFindingsPage(findings: MockFinding[], url: URL) {
  const sla = url.searchParams.get("sla")
  const priority = url.searchParams.get("priority")
  const status = url.searchParams.get("status")
  const exposure = url.searchParams.get("exposure")
  const ownerService = url.searchParams.get("owner_service")?.trim().toLowerCase()
  const query = url.searchParams.get("q")?.trim().toLowerCase()
  const kev = boolParam(url, "kev")
  const openWork = boolParam(url, "open_work")
  const assetId = url.searchParams.get("asset_id")
  const epssMin = numericParam(url, "epss_min")
  const epssMax = numericParam(url, "epss_max")
  const cvssMin = numericParam(url, "cvss_min")
  const cvssMax = numericParam(url, "cvss_max")
  const sort = url.searchParams.get("sort") ?? "operational"
  const direction = url.searchParams.get("direction") ?? "asc"
  const offset = numericParam(url, "offset") ?? 0
  const limit = numericParam(url, "limit") ?? 100
  const filtered = findings.filter((finding) => {
    if (sla && finding.sla_state !== sla) return false
    if (priority && finding.priority !== priority) return false
    if (status && finding.status !== status) return false
    if (openWork !== null && isMockOpenWork(finding) !== openWork) return false
    if (exposure && finding.exposure !== exposure) return false
    if (kev !== null && finding.in_kev !== kev) return false
    if (assetId && finding.asset_id !== assetId) return false
    if (
      ownerService &&
      !`${finding.owner} ${finding.business_service}`
        .toLowerCase()
        .includes(ownerService)
    ) {
      return false
    }
    if (query && !findingSearchText(finding).includes(query)) return false
    if (epssMin !== null && finding.epss < epssMin) return false
    if (epssMax !== null && finding.epss > epssMax) return false
    if (cvssMin !== null && finding.cvss_base_score < cvssMin) return false
    if (cvssMax !== null && finding.cvss_base_score > cvssMax) return false
    return true
  })
  const sorted = [...filtered].sort((a, b) => {
    switch (sort) {
      case "score":
        return compareNumber(a.risk_score, b.risk_score, direction)
      case "epss":
        return compareNumber(a.epss, b.epss, direction)
      case "cvss":
        return compareNumber(a.cvss_base_score, b.cvss_base_score, direction)
      case "priority":
        return compareText(a.priority, b.priority, direction)
      case "status":
        return compareText(a.status, b.status, direction)
      case "cve":
        return compareText(a.cve_id, b.cve_id, direction)
      case "component":
        return compareText(a.component_name, b.component_name, direction)
      case "owner":
        return compareText(a.owner, b.owner, direction)
      case "last_seen":
        return compareText(a.last_seen_at, b.last_seen_at, direction)
      default:
        return 0
    }
  })
  return {
    count: sorted.length,
    data: sorted.slice(offset, offset + limit),
    summary: boolParam(url, "include_summary")
      ? {
          by_priority: countByPriority(sorted),
          kev: sorted.filter((finding) => finding.in_kev).length,
          open_work: sorted.filter(isMockOpenWork).length,
          overdue: sorted.filter((finding) => finding.sla_state === "overdue")
            .length,
        }
      : null,
  }
}

function countByPriority(findings: MockFinding[]) {
  const counts: Record<string, number> = {}
  for (const finding of findings) {
    counts[finding.priority] = (counts[finding.priority] ?? 0) + 1
  }
  return counts
}

function isMockOpenWork(finding: MockFinding) {
  return ["open", "in_review", "remediating"].includes(finding.status)
}

function findingSearchText(finding: MockFinding) {
  return [
    finding.cve_id,
    finding.component_name,
    finding.component_version,
    finding.component_purl,
    finding.asset_name,
    finding.asset_key,
    finding.owner,
    finding.business_service,
    finding.rationale,
    finding.recommended_action,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase()
}
