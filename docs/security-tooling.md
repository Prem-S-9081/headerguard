# HeaderGuard security tooling

Status: K5A-3, 2026-12-24. Configuration and local execution results are owner-reported unless otherwise stated. This document supplements, rather than replaces, the Phase 4R J8C evidence register and I2a authenticity limitation.

## Controls and responsibilities

| Control | Role and policy |
| --- | --- |
| CodeQL | Static security analysis; required main-branch check. |
| Dependabot | Dependency alerts and security updates; primary automated dependency PR mechanism. |
| GitHub secret scanning and push protection | Credential detection and prevention. |
| Trivy | Filesystem vulnerability, secret and misconfiguration scanning; HIGH/CRITICAL failure policy. |
| pnpm audit | Full and production dependency audits; review all reported severities. |
| ESLint, TypeScript, regression tests | Code quality, type safety and behavioral security; preserve independent assertions. |
| Snyk Open Source | Additional dependency intelligence, including pnpm development dependencies and manifest/lockfile consistency. |
| Snyk Code | Additional source analysis; external source processing and retention apply. |
| Semgrep CE | Local custom privacy/security pattern checks and CI advisory findings. |

Owner confirms GitHub protections, Snyk repository access restriction, automatic monitoring configuration, PR checks and notifications. Actual live PR behavior remains to be verified. Snyk automatic fix/upgrade PRs, Agent Fix and vulnerability patches are disabled; no automatic merging. Open Source PR policy targets newly added dependencies with issues; Code analysis initially uses High threshold. IaC detection remains enabled; no cloud account integration required. Notifications cover all vulnerability severities and weekly reports. Review usage weekly (displayed limits: private manifests 200, IaC 300, Code 100 tests per month; open source manifests unlimited). Do not assume zero displayed consumption proves unlimited scanning.

## Semgrep

Workflow: `.github/workflows/semgrep.yml`; rules and regression fixtures: `.semgrep/headerguard-security.yml` and `.semgrep/headerguard-security.ts`. Version 1.190.0; no cloud token; metrics and version check disabled. Read-only contents permission, pinned checkout, no persisted checkout credentials, 15-minute timeout. Runs on PRs to main, pushes to main, Mondays 05:30 UTC and manual dispatch. Validates rules and runs rule tests before scanning engine source and apps/web/src if present. Findings are advisory initially; scanner errors must be investigated. Inline nosem suppressions are disabled for scanning. Python transitive dependencies are not hash-locked. No claim of fully offline execution: installation retrieves packages.

Rules HG-SG-001 through HG-SG-006 cover selected network, storage, logging, dynamic execution, HTML and communication APIs. They are pattern checks, not proof of data flow or privacy. Review coverage as UI paths and APIs evolve (including TSX and framework-specific sinks); do not assume every future source directory is scanned. Owner reports six rule tests passed and zero engine findings/errors. Live workflow remains unverified.

## Triage and release policy

Review every finding, including advisory findings. Record affected versions, paths, exposure, evidence, severity, owner, remediation and any time-limited acceptance. No blanket ignores or automatic fixes. HG-SCA-001 is open under the separately documented owner acceptance. Clean pnpm audits do not negate Snyk findings. Re-run relevant verification after changes; engine changes require appropriate reassessment. Before merge verify live CI, CodeQL, Trivy, Semgrep and Snyk PR results; do not bypass required checks. Review any scanner failure or new finding before merge. Snyk and Semgrep required-check enforcement may be considered after live behavior is verified.

Use synthetic or appropriately sanitized fixtures; never send actual user email data to scanners or commit secrets. Snyk source processing is distinct from browser-local runtime privacy. Semgrep is not a substitute for CodeQL or independent behavioral testing. OWASP Dependency-Check deferred due overlapping coverage; OWASP PTK planned for Phase 7 using a dedicated browser profile and synthetic inputs.

## Evidence limitations

J9 ACCEPT and positive tests were owner-reported; no independent report or executable tests were produced. K4 and K5A-2 results are owner-reported. Initial Snyk code scan on remote main showed zero findings; dependency scan showed two occurrences of one Medium vulnerability. This is not a scan of the uncommitted final candidate. Final candidate inventory and live checks remain pending. Engine acceptance is not application or production release acceptance. I2a remains applicable: semantic consistency is not authenticity or original-input integrity.

## K6A dependency backports (2026-12-25)

The URI.js 4.4.1 and AJV 6.15.0 native pnpm patches are retained in the repository. Permanent CI runs `scripts/k6a-verify-backports.cjs` and `scripts/k6a-verify-ajv-bundles.cjs` after frozen installation, with 60-second limits. Both must pass. Preserve existing CI gates. The temporary validation workflow is excluded from integration. See the K6A evidence register for scope and limitations. Snyk may still flag unchanged versions; no suppression or additional risk acceptance is authorized. Live release-branch verification remains pending.
