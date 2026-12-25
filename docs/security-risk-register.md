# HeaderGuard security risk register

## HG-SCA-001 — picomatch incorrect regular expression

- Identified and approved: 2026-12-24.
- Owner: HeaderGuard project owner (explicit approval in project conversation).
- Status: Open; temporary risk acceptance for 30 days, expires 2027-01-23. No automatic renewal.
- Review: weekly and immediately on changed exposure, exploit evidence or compatible remediation availability.
- Advisory: CVE-2026-138148; CWE-185; SNYK-JS-PICOMATCH-23050693; vendor Medium, CVSS v4 6.9 / v3.1 5.3.
- Affected installed version: picomatch 4.0.7. Snyk reported no supported fix; owner registry output listed 4.0.7 as latest. Recheck before remediation; upstream fix availability is not equivalent to a published package fix.
- Evidence: Snyk engine and web project screenshots show the same advisory (two occurrences, one unique vulnerability). Local pnpm dependency output shows development paths through Vitest 5.1.2, coverage-v8, Vite 7.3.8, tinyglobby 0.2.17, fdir 6.5.0 and typescript-eslint 8.77.0. Production-only listing reported no picomatch; full and production pnpm audits reported no known vulnerabilities. No independent CI exploitability or production bundle assessment has been completed.
- Impact: globstar patterns may fail to match line terminators, allowing exclusion bypass when an attacker controls names. Potential development/CI exposure; browser runtime exposure not identified, not proven absent.
- Treatment: preserve accepted engine and lockfile; no forced upgrade, unpublished Git dependency, patch or permanent suppression at this checkpoint. Keep Snyk findings visible. Use reviewed repository changes, trusted development inputs, sanitized fixtures, restricted CI permissions; do not rely on affected glob exclusions as a security boundary.
- Remediation: monitor official compatible patched releases; review dependency paths, update under controlled review, verify frozen installation, static checks, tests, dependency scans and relevant security checks. Close only when affected paths are remediated and evidence recorded. Reassess immediately if production inclusion or practical exploitability is identified. At expiration, obtain explicit renewed acceptance or remediate before further release approval.

Advisory: https://security.snyk.io/vuln/SNYK-JS-PICOMATCH-23050693

This acceptance is not a vulnerability fix, scanner suppression or authorization to bypass CI. It does not extend to other findings.

## HG-SCA-002 — URI.js Infinite Loop

- Severity: High (reported Snyk classification). Owner: HeaderGuard project owner.
- Status: Open; K6A candidate rejected by independent review; corrected K6B candidate passed owner-reported Windows and Linux validation. Independent reassessment and Snyk disposition pending. No risk acceptance or suppression.
- Affected path: development ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1; AJV bundled copies also patched. Production-only dependency listings reported empty; production bundle exposure not independently established.
- Treatment: canonical pnpm patches for both packages; retain exact versions, lockfile and installed-code regression checks. See `phase4r-k6a-backport-verification.md`.
- Review before merge and on upstream compatible fix availability. Confirm advisory mapping against live Snyk evidence; do not close on clean pnpm audit alone. Replace backports with supported fixes when available and revalidate.

## HG-SCA-003 — URI.js Improper Encoding or Escaping of Output

- Severity: Medium (reported Snyk classification). Owner: HeaderGuard project owner.
- Status: Open; K6A candidate rejected by independent review; corrected K6B candidate passed owner-reported Windows and Linux validation. Independent reassessment and Snyk disposition pending. No risk acceptance or suppression.
- Affected path: development ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1; AJV bundled copies also patched. Production-only dependency listings reported empty; production bundle exposure not independently established.
- Treatment: canonical pnpm patches for both packages; retain exact versions, lockfile and installed-code regression checks. See `phase4r-k6a-backport-verification.md`.
- Review before merge and on upstream compatible fix availability. Confirm advisory mapping against live Snyk evidence; do not close on clean pnpm audit alone. Replace backports with supported fixes when available and revalidate.

## HG-SCA-004 — URI.js Uncaught Exception

- Severity: Medium (reported Snyk classification). Owner: HeaderGuard project owner.
- Status: Open; K6A candidate rejected by independent review; corrected K6B candidate passed owner-reported Windows and Linux validation. Independent reassessment and Snyk disposition pending. No risk acceptance or suppression.
- Affected path: development ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1; AJV bundled copies also patched. Production-only dependency listings reported empty; production bundle exposure not independently established.
- Treatment: canonical pnpm patches for both packages; retain exact versions, lockfile and installed-code regression checks. See `phase4r-k6a-backport-verification.md`.
- Review before merge and on upstream compatible fix availability. Confirm advisory mapping against live Snyk evidence; do not close on clean pnpm audit alone. Replace backports with supported fixes when available and revalidate.

## HG-SCA-005 — Supplementary Unicode compatibility

- Severity: Low (independent review F-04); owner: HeaderGuard project owner.
- Status: Open; corrected K6B candidate has targeted regression coverage; independent acceptance pending. No risk acceptance.
- Scope: four-byte UTF-8, adjacent valid octets and mailto encoding; see K6B evidence.
- Review before merge and on dependency changes.
