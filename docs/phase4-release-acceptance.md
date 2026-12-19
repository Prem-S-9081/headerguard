# Phase 4 release candidate — consolidated acceptance

Status: owner-approved scoped engine acceptance (Option B), 2026-12-19. This document supersedes historical pending-test statements in the incremental acceptance records, not their technical limitations.

## Verification record

Owner confirmed typecheck, test, build and lint successful after the DET-019 trace cardinality correction: 435 regression tests, one skipped opt-in benchmark in the default run, 22 test files expected.

The authoring environment has not independently reproduced these results. Earlier owner-reported production and full dependency audits returned no known vulnerabilities.

Lockfile SHA-256: `d82eab16fb9a728b7cea5c2415ec7586a52fdbb1ca5b70dc1d13cc0ff8d84720`.

## Performance verification

Earlier benchmark (before trace correction): Node v22.21.0, mixed-1000, ten samples, median 20.6705 ms, maximum 33.644 ms, heap delta 22,989,488 bytes.

Five subsequent benchmark runs passed, with a median of run medians of approximately 22.72 ms and a highest observed latency of approximately 36.04 ms.

No approved latency or memory budget exists. Heap delta is not a peak memory or memory leak measurement.

## Gate disposition

| Gate | Disposition | Evidence / boundary |
|---|---|---|
| 4E.1 | Accepted with scope limitation | 172 explicit names; 22 blueprint names reconciled; 75 lexical sample candidates dispositioned. Original expanded master registry unavailable. |
| 4E.2 | Verified baseline | Integrated pipeline and owner regression results. |
| 4E.3 | Verified with limits | Evidence references and consistency checks, not full derived-field recomputation or authenticity. |
| 4E.4 | Diagnostic complete | Bounded-input tests and benchmarks; no formal performance budget. |
| 4E.5 | Engine scope verified with limits | Network tripwire tests; no browser runtime audit or dependency-wide isolation proof. |
| 4E.6 | Partial review accepted | Targeted official-source review in phase4e-documentation-review.md; not exhaustive vendor or RFC grammar validation. |
| 4E.7 | Verified baseline | Seven sanitized sample-derived fixtures, not verbatim production captures. |
| 4E.8 | Verified baseline | Owner verification and earlier clean audits on unchanged lockfile. |
| 4E.9 | Consolidated | This record and existing coverage matrices. |
| 4E.10 | Scoped acceptance approved | Owner selected Option B; full original specification is not certified. |

## Release decision

Option A: supply the exact original expanded master registry and retain exhaustive documentation validation as an acceptance requirement. Reconcile every entry and validate remaining semantic mappings before certification.

Option B: explicitly approve scoped engine acceptance against the available blueprint, existing inventory and sample dispositions.

Owner explicitly approved Option B on 2026-12-19. Phase 4 engine scope is accepted with documented limitations.

## Accepted technical limitations

- Original expanded master header registry unavailable.
- Incomplete vendor and RFC documentation validation.
- No comprehensive brand ownership or confusable database.
- No comparable explicit negative phishing verdict mapping.
- Selected Unicode manipulation controls only.
- No formal performance budget.
- Browser privacy validation deferred until frontend implementation.
- No independent cryptographic authentication or trust verification.
- Local runtime verification not independently reproduced in the authoring environment.

These limitations are retained, not resolved. Scoped acceptance does not certify the entire original specification or future UI.

## Post-acceptance security hardening

Owner H3 verification completed successfully.

- Regression tests: 459 passed, zero failed.
- One opt-in performance benchmark skipped as expected.
- Test files: 24 passed, one skipped.
- Targeted security regression tests: 107 passed.
- Full uncached verification: 4/4 tasks successful.

### Final coverage

| Metric | Actual | Advisory target | Disposition |
|---|---|---|---|
| Statements | 98.81% | 98% | Met |
| Branches | 96.55% | 97% | Below advisory target by 0.45 percentage points |
| Functions | 100% | 100% | Met |
| Lines | 99.58% | 99% | Met |

Coverage targets are advisory, not mandatory release gates.

The bounded security hardening review is complete. No further coverage-only iteration is recommended. Defensive guards remain intact.

See phase4-final-security-review.md for residual dispositions and limitations. Earlier pending-test statements in incremental records are historical.

The original Option B scoped acceptance remains unchanged. Runtime results were verified in the project owner's local environment and were not independently reproduced in the authoring environment.

## Final Git verification

Final staged-content verification, Git commit, push and remote commit verification remain pending.
