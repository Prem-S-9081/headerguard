# K6B corrective backport verification — 2026-12-25

Status: candidate only; no merge authorization or scanner exception. K6A independent review rejected the prior candidate. HG-SCA-001 acceptance remains unchanged.

## Evidence

- Candidate archive SHA-256: a325729a197b1354b6914b06a9e6c0cf9b18ef059ede5949cd19c4956afcf7e2 (recomputed).
- AJV patch SHA-256: 91bcceda8d34222b02ff3b9a463e568ed0d5b30a0d215025be0a8a6278fbcbe4.
- URI patch SHA-256: 38377fb334c04d6e920bb4fcbf2be577dca581fde020a6e7c5cccb3658dc67ac.
- Owner lockfile diff: AJV 3gc6ysysj4msqcl6iahkot5eei; URI kjtf3lzauf3dp6tafkjxu3zzzu; no unrelated upgrades shown.
- Windows owner logs: 14 integrity checks, 30 URI groups, 3 AJV smoke tests, 30 embedded groups, 10 reference cases, 325 distribution checks. Owner confirmed workspace gates and audits passed. Six whitespace warnings were single-space patch context lines.
- Linux screenshot: job succeeded in 49 seconds, all displayed steps passed including coverage, H4E, I8, ReDoS, audits and repository integrity. Exact commit and expanded logs not supplied.
- K6B-9: both patches freshly applied to original tarballs; expanded AJV verifier executed on both extracted bundles with dependency discovery redirected to isolated directory. Both rejected malformed reference and accepted legitimate control. Installed-workspace rerun pending.
- Prior differential result artifacts record 4224 identical AJV outcomes per bundle comparison, 507 shared failures, 286 compile errors. Prior URI harness reported 709 assertions per build. Not equivalent to full upstream suites or reviewer configuration.

## Independent findings disposition

| Finding | Candidate treatment / remaining gate |
|---|---|
| F-01 | Prototype header guard; targeted checks passed; independent retest pending. |
| F-02 | Missing domain guard; targeted checks passed; independent retest pending. |
| F-03 | Recipient integrity and equality corrections; independent retest pending. |
| F-04 | Codepoint-aware UTF-8 decoding; HG-SCA-005 remains open pending review. |
| F-05 | Fragment correction; malformed punycode distribution differences not exhaustively resolved. |
| F-06 | Regenerated maps reference JS rather than original TS; banner restoration previously reported; independent build review pending. |
| F-07 | Optimized decoder; earlier bounded benchmarks reported improvement; reviewer-scale performance retest pending. |
| F-08 | Five-distribution verifier and version/hash checks; expanded malicious AJV reference test now passes isolated bundles; installed CI rerun pending. |
| F-09 | Scanner recognition unresolved; clean pnpm audits do not clear Snyk findings. |

Advisory mapping from prior review: HG-SCA-002 SNYK-JS-URIJS-19963963 / CVE-2026-93690 (secondary); HG-SCA-003 SNYK-JS-URIJS-19963961 / CVE-2026-93751 (reviewer confirmed); HG-SCA-004 SNYK-JS-URIJS-20341609 / CVE-2026-103387 (inferred). No live advisory verification in this checkpoint.

## Remaining gates

Rerun expanded verifier on Windows and Linux; capture exact validation commit and workflow run URL, export final validation files and compare risk register against current branch before replacement. Independent reassessment, Snyk disposition and explicit release integration approval remain mandatory. Do not merge temporary workflow into release branch. No additional acceptance or suppression.
