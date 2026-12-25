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
- Status: Open; K6A candidate rejected by independent review; corrected K6B candidate passed owner-reported Windows and Linux validation. Assistant-led reassessment found targeted remediation effective; release acceptance rejected pending residual-risk and Snyk disposition. Independent third-party assurance unavailable. Owner conditionally authorized advisory-specific, exact-path Snyk exceptions for at most 30 days from activation, weekly review; inactive pending fresh corrected-candidate scan and path verification. No suppression currently active.
- Affected path: development ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1; AJV bundled copies also patched. Production-only dependency listings reported empty; production bundle exposure not independently established.
- Treatment: canonical pnpm patches for both packages; retain exact versions, lockfile and installed-code regression checks. See `phase4r-k6a-backport-verification.md`.
- Review before merge and on upstream compatible fix availability. Confirm advisory mapping against live Snyk evidence; do not close on clean pnpm audit alone. Replace backports with supported fixes when available and revalidate.

## HG-SCA-003 — URI.js Improper Encoding or Escaping of Output

- Severity: Medium (reported Snyk classification). Owner: HeaderGuard project owner.
- Status: Open; K6A candidate rejected by independent review; corrected K6B candidate passed owner-reported Windows and Linux validation. Assistant-led reassessment found targeted remediation effective; release acceptance rejected pending residual-risk and Snyk disposition. Independent third-party assurance unavailable. Owner conditionally authorized advisory-specific, exact-path Snyk exceptions for at most 30 days from activation, weekly review; inactive pending fresh corrected-candidate scan and path verification. No suppression currently active.
- Affected path: development ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1; AJV bundled copies also patched. Production-only dependency listings reported empty; production bundle exposure not independently established.
- Treatment: canonical pnpm patches for both packages; retain exact versions, lockfile and installed-code regression checks. See `phase4r-k6a-backport-verification.md`.
- Review before merge and on upstream compatible fix availability. Confirm advisory mapping against live Snyk evidence; do not close on clean pnpm audit alone. Replace backports with supported fixes when available and revalidate.

## HG-SCA-004 — URI.js Uncaught Exception

- Severity: Medium (reported Snyk classification). Owner: HeaderGuard project owner.
- Status: Open; K6A candidate rejected by independent review; corrected K6B candidate passed owner-reported Windows and Linux validation. Assistant-led reassessment found targeted remediation effective; release acceptance rejected pending residual-risk and Snyk disposition. Independent third-party assurance unavailable. Owner conditionally authorized advisory-specific, exact-path Snyk exceptions for at most 30 days from activation, weekly review; inactive pending fresh corrected-candidate scan and path verification. No suppression currently active.
- Affected path: development ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1; AJV bundled copies also patched. Production-only dependency listings reported empty; production bundle exposure not independently established.
- Treatment: canonical pnpm patches for both packages; retain exact versions, lockfile and installed-code regression checks. See `phase4r-k6a-backport-verification.md`.
- Review before merge and on upstream compatible fix availability. Confirm advisory mapping against live Snyk evidence; do not close on clean pnpm audit alone. Replace backports with supported fixes when available and revalidate.

## HG-SCA-005 — Supplementary Unicode compatibility

- Severity: Low (independent review F-04); owner: HeaderGuard project owner.
- Status: Open; corrected K6B candidate has targeted regression coverage; assistant-led targeted checks passed; retain open for monitoring. No risk acceptance.
- Scope: four-byte UTF-8, adjacent valid octets and mailto encoding; see K6B evidence.
- Review before merge and on dependency changes.

## HG-SCA-006 — Inherited mailto normalization collisions

- Status: Open; provisional Low severity; owner approved temporary acceptance on 2026-12-25, expires 2027-01-24, no automatic renewal. Effective for current engine-only scope following owner-reported production checks. Weekly review, first 2027-01-01. No scanner suppression.
- Evidence: pristine and K6B CommonJS both equate malformed body/subject percent encodings, discard a `__proto__` header and truncate a body containing an additional equals sign. Sixteen tested AJV reference substitutions returned missing-reference errors. This does not exclude other paths.
- Exposure: development dependency path reported by owner; owner reported empty production listings for AJV and URI.js and no engine dist signature matches after successful build. No browser artifact exists; verify browser bundle before browser release. Reassess immediately on changed exposure, exploit evidence or compatible fix. Do not use mailto normalization as an authorization or identity boundary.
- Treatment: retain tracking; assess upstream fix and actual call sites before release.

### K6C — Temporary Snyk exceptions

- Owner authorization: 2026-12-25.
- Scope: HG-SCA-002, HG-SCA-003, HG-SCA-004.
- Policy: packages/engine/.snyk.
- Dependency path: eslint@10.17.0 > ajv@6.15.0 > uri-js@4.4.1.
- Expiration: 2027-01-24T00:00:00.000Z.
- First review: 2027-01-01; weekly thereafter.
- Status: authorized; scanner recognition pending.
- URI.js patch SHA-256: 38377FB334C04D6E920BB4FCBF2BE577DCA581FDE020A6E7C5CCCB3658DC67AC
- AJV patch SHA-256: 91BCCEDA8D34222B02FF3B9A463E568ED0D5B30A0D215025BE0A8A6278FBCBE4
- All three risks remain open.
- Reassess immediately upon dependency or patch changes,
  production exposure, or availability of an official fix.
- No permanent, package-wide, or severity-wide exceptions.
- Existing security verification gates remain mandatory.
- HG-SCA-001 and HG-SCA-006 are unaffected.
