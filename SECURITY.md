# Security Policy

## Supported Use

`vuln-prioritizer-workbench` is a defensive local self-hosted Workbench for known CVEs
and imported findings. It is not a scanning engine,
exploit framework, or asset discovery platform.

The Workbench is local-first and self-hosted by default. Treat it as a trusted
single-workspace operator tool unless the public deployment runbook, threat
model, release evidence ledger, and final release scorecard all cover the target
deployment's TLS/proxy configuration, backup and restore, audit retention,
local access boundary, upload/download storage, and residual risks.

The project does not accept changes that turn the tool into an exploit runner,
PoC generator, credential tester, active network probe, attack simulator,
autopatcher, or heuristic/AI CVE-to-ATT&CK mapper.

## Reporting a Security Issue

If you discover a security issue in this repository, do not open a public bug report first.

Preferred disclosure path:

1. Use GitHub private vulnerability reporting for this public repository:
   https://github.com/Noetheon/vuln-prioritizer-workbench/security/advisories/new
2. Review published advisories and policy details at:
   https://github.com/Noetheon/vuln-prioritizer-workbench/security
3. If that GitHub flow is temporarily unavailable, contact the repository maintainer privately through https://github.com/Noetheon before any public disclosure.

Avoid posting proof-of-concept exploit details, weaponized payloads, or sensitive reproduction steps in public issues.

Safe disclosure guidance:

- Report the minimum reproduction detail needed to confirm impact.
- Redact tokens, cookies, API keys, private scan exports, customer names,
  internal hostnames, and absolute local paths.
- Prefer synthetic files or sanitized exports when a parser/import issue is
  involved.
- Do not attach exploit payloads, live target details, public proof-of-concept
  links, or instructions for active exploitation to public tickets.

## Supported Versions

| Version line | Status |
| --- | --- |
| `1.x` | supported |
| `< 1.0.0` | best effort only |

## Expected Reporter Content

Include, when possible:

- affected version or commit
- clear impact summary
- exact reproduction prerequisites
- whether the issue affects the Workbench, domain package, packaging, release workflow, or repository configuration
- whether the issue requires local Workbench access, a crafted
  input file, or a specific deployment configuration
- whether the issue touches Workbench API/local access behavior, uploads, report
  downloads, evidence bundles, provider snapshots, or generated artifacts

## Maintainer Response Expectations

- Initial acknowledgement target: within 7 days of receiving a complete report.
- Triage and severity assessment target: within 14 days.
- Coordinated disclosure window: up to 90 days from initial report to allow users a safe update path before public advisory details are published.
- Public discussion should wait until impact and mitigation are understood.
- Fix publication should avoid revealing unnecessary exploit detail before users have a reasonable update path.

## Project-Specific Notes

- The tool consumes public vulnerability data from NVD, FIRST EPSS, and CISA KEV.
- Network integrations should remain limited to documented, official sources.
- Optional ATT&CK support must stay offline-mapping-based unless the project explicitly adopts a reviewed live approach.
- XML, SBOM, scanner, and advisory inputs are treated as local exported evidence
  files. The tool must not scan remote systems to create those files.
- Public internet deployment remains gated by the threat model, public
  deployment runbook, release evidence ledger, and final release scorecard. Do
  not claim public deployment certification from local quickstart or
  package-release evidence alone.
- Documentation or release text that mentions security posture should follow
  the evidence routing in `docs/documentation-evidence-matrix.md`, especially
  when the claim depends on live provider behavior, public deployment topology,
  or archived issue evidence.
