# Workbench Offline Demo Runbook

This runbook keeps the Workbench demo reproducible without live provider calls.
It uses the checked-in locked provider snapshot and local fixture inputs for the
**Online Shop Demo Workspace** risk operations review.

## Scope

- Demonstrates import, prioritization, provider freshness, findings triage,
  assets, risk acceptance, reports, and evidence bundles.
- Uses existing CVE/scanner fixtures; the Workbench does not scan systems or test exploitability.
- Keeps ATT&CK context defensive and optional. Do not present mappings as proof that exploitation occurred.

## Preflight

```bash
make install
make provider-snapshot-validate
python3 -m pytest -q backend/tests/api/test_workbench_local_runtime_smoke.py backend/tests/api/import_contracts backend/tests/api/report_contracts --no-cov
make dependency-audit
pipx install --force ./backend
vpw serve --data-dir ./build/vpw-offline-demo
```

Open `http://127.0.0.1:8765` and use **Load demo workspace**. The packaged
snapshot loads or repairs the deterministic Online Shop Demo Workspace. The
browser demo uses the active backend in `backend/app`, the generated `/api/v1`
React client, and the supervised in-process worker. Imports, provider
refreshes, report generation, retry, and cancellation remain durable Workflow
v2 jobs.

Maintainers must still run the deprecated Compose/PostgreSQL compatibility
smoke before a transition release. It defaults to backend `18080` and frontend
`15174`:

```bash
DOCKER_DEMO_BACKEND_PORT=18081 DOCKER_DEMO_FRONTEND_PORT=15175 make docker-demo-smoke
```

If `pip-audit`, npm, or advisory data is unavailable, record that as a release-checklist exception instead of treating the offline browser demo itself as failed.

## Demo Steps

1. Open **Overview**.
2. Select **Load demo workspace**, or use the URL opened by
   `bash scripts/launch-workbench.sh demo`. The application creates the
   Online Shop Demo Workspace using the standard import and report services.
3. Confirm that **Overview** shows 32 total findings. Compare the total
   with the open count in **Triage**. Accepted and closed findings are
   excluded from open work.
4. In **Triage**, filter by priority, KEV, owner, service, or status.
   Reset the filters before searching for a CVE.
5. Open `CVE-2021-44228` and review the priority, EPSS, CVSS, KEV status,
   component, asset, owner, and evidence. Select **ATT&CK / TTP** to inspect
   the curated mapping.
6. Open an unmapped XZ finding and confirm that the Workbench leaves its
   ATT&CK mapping empty.
7. Open **Assets** and check the service, owner, environment, exposure,
   and linked findings for an asset.
8. Open **Risk Acceptance** and compare active decisions, upcoming expirations,
   and reviews due. A single decision can cover multiple findings.
9. Open **Data Sources** to check NVD, EPSS, and KEV status, cache age,
   snapshot mode, and data quality. A locked snapshot makes the demo
   reproducible even after the snapshot becomes stale.
10. Open **Evidence Center** and select the demo import run. Inspect the
    Markdown, HTML, `analysis-result.v2.json`, CSV, SARIF, ATT&CK Navigator,
    and Evidence ZIP artifacts generated from that run.
11. Download the Evidence ZIP and select **Verify bundle** to check its
    manifest.
12. Open **Workspace Settings** to check local access, runtime health, and
    diagnostics. Keep secrets out of screenshots and exports.

## Readiness Checks

| Check | Evidence to capture |
| --- | --- |
| Security headers | `tests/api/test_workbench_local_runtime_smoke.py` and an optional `curl -I http://127.0.0.1:8000/api/v1/utils/health-check/` capture showing `nosniff`, `DENY`, and CSP. |
| Upload filename/path validation | `tests/api/import_contracts/` covers active `/api/v1` upload size, suffix, MIME, path, and provider snapshot validation. |
| Report/evidence downloads | `tests/api/report_contracts/`; browser evidence should show report links and Evidence ZIP verification. |
| 10k findings API smoke | `make performance-smoke` imports 10,000 findings, checks pagination, then adds one scope and verifies bounded project-global reranking across all 10,001 findings. |
| Docker demo smoke | `make docker-demo-smoke` output showing `/api/v1/utils/health-check/` succeeds, the Compose Postgres Alembic/schema/repository smoke passes, and the local import/provider smoke tears down cleanly. |
| Dependency audit | `make dependency-audit` result for the backend Python lock and frontend runtime plus dev/build-chain dependencies, or a documented exception when audit tooling or advisory data is unavailable. |
| Demo evidence bundle | Generate JSON, Markdown, HTML, and Evidence ZIP from the Workbench report page and verify the ZIP through the report API. |
| Provider replay | `make provider-snapshot-validate` plus the Workbench import test showing locked provider snapshot replay without live keys. |

## Updating the Demo Provider Snapshot

Only update `data/demo_provider_snapshot.json` as an intentional release task.
The snapshot must remain a valid explicit `provider-snapshot.v1.json` artifact
and must not depend on reviewer API keys or live provider availability.

1. Refresh `data/demo_provider_snapshot.json` from reviewed provider data in a
   controlled maintainer environment.

2. Re-run the local Workbench validation:

   ```bash
   make provider-snapshot-validate
   python3 -m pytest -q backend/tests/api/import_contracts backend/tests/api/report_contracts --no-cov
   ```

3. Review the snapshot diff before committing. Expected changes are provider
   dates, source hashes, provider records, and generated demo artifact hashes.
   Do not commit secrets, local private paths, or customer scanner exports.

## Screenshot Evidence List

- Setup or project creation page.
- Import form with locked provider snapshot selected.
- Dashboard with priority counts and provider freshness.
- Findings table with filters applied.
- Finding detail showing CVSS, EPSS, KEV, component, asset, owner, rationale, recommended action, and raw evidence.
- Providers page showing NVD, EPSS, KEV status, cache state, and snapshot state.
- Risk Acceptance page showing active, expiring soon, and review-due decisions.
- Settings page showing local workspace, runtime, and provider diagnostics without secret values.
- Evidence Center showing generated JSON, Markdown, HTML, and Evidence ZIP.
- Downloaded Evidence ZIP verification output.

Checked-in README screenshots from the current offline demo path:

- `docs/examples/media/workbench-dashboard.png`
- `docs/examples/media/workbench-findings.png`
- `docs/examples/media/workbench-finding-detail-ttp.png`
- `docs/examples/media/workbench-risk-acceptance.png`
- `docs/examples/media/workbench-reports-evidence.png`

These screenshots should show the current Online Shop Demo Workspace. Refresh
them intentionally after demo data or primary navigation changes.

## Fallback Artifacts

If the browser demo cannot be shown, use these checked-in or generated artifacts:

- `docs/example_report.md`
- `docs/example_attack_report.md`
- `docs/examples/example_report.html`
- `docs/examples/vpw-054-workbench-technical-report.md`
- `docs/examples/vpw-054-workbench-executive-report.html`
- `docs/examples/vpw-054-workbench-analysis-result.v2.json`
- `docs/examples/example_pr_comment.md`
- `docs/examples/example_results.sarif`
- `data/demo_provider_snapshot.json`

Historical `build/v1.0-demo-*` artifacts may appear in older release notes, but
they are ignored local outputs and are not current checked-in fallback
artifacts.

## No-Secret Rules

- Do not show environment variable values.
- Do not show local private paths outside the repository.
- Do not upload customer scanner exports for the public demo.
- Do not show API keys, tokens, cookies, or shell history.

## Residual Gaps to State in Demo Notes

- The Workbench remains local-first and is not ready for internet-exposed or multi-tenant operation.
- Evidence bundles are integrity-checked ZIP artifacts, not encrypted archives.
- SQLite or Postgres backup, retention, volume permissions, and filesystem
  protections remain operator responsibilities.
- Live provider availability is not required for this demo; locked snapshots and local fixtures are the reproducible local demo path.
