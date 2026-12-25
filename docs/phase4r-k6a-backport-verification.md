# Phase 4R K6A backport verification

Date: 2026-12-25. Status: integration evidence prepared; live release PR checks pending.

## Scope and evidence

Development dependency chain: ESLint 10.17.0 → AJV 6.15.0 → URI.js 4.4.1. Canonical patches cover URI.js distributions and AJV embedded copies. Targeted changes address dot-segment processing, malformed percent encoding and missing mailto parameter values. No package version upgrade. HG-SCA-002 through 004 remain open pending Snyk reassessment; HG-SCA-001 acceptance is unchanged (expires 2027-01-23).

Current archive SHA-256: `0A2C1B02A4F207567A8F8243FED96F879DD86D2C8704F65967B6030E15640179`. Independently checked ZIP CRC and compared both patches, root manifest and lockfile byte-for-byte with the canonical candidate archive (`948E9DE532B4AD03829D677CB18245F8DD69249943D8891A2E144B3897430493`). All four matched. Uploaded permanent CI lacked both backport checks; this update adds them without removing existing checks. Verification scripts were inspected as source; not executed in this documentation step.

## Owner-reported validation

- Windows and temporary GitHub Linux workflow: frozen install, 11 installed file hashes, 30 standalone URI regression groups, 3 AJV smoke tests, 30 embedded URI regression groups and 10 reference cases passed.
- Typecheck, lint, build, engine 656 passed / 1 expected failure / 1 skipped; H4E 29, I8 14, ReDoS 10 passed. Full and production pnpm audits reported zero findings.
- Integration run had ARC-Seal hostile whitespace timing failure: 1956.625 ms against 1500 ms threshold. Owner subsequently reported passing rerun; individual rerun logs not supplied. Cause unconfirmed; do not weaken threshold or infer resolution of underlying timing variability.

## Release conditions and limitations

Full upstream dependency suites have not been run. Targeted tests do not prove exhaustive remediation. Snyk recognition remains unresolved; no new acceptance or suppression. Production dependency absence is owner-reported, not a production bundle audit. Permanent CI must execute both scripts successfully on the release PR, alongside all existing checks. Review actual Snyk advisory identifiers and results before merge. Keep the temporary validation workflow out of the release branch. Revalidate patches and hashes on dependency updates. Phase 5 remains suspended until Phase 4R closure.
