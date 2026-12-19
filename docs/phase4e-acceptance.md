# Phase 4E acceptance audit — candidate, not certified

Baseline: owner reported 424 passing tests across 21 files. Seven new parameterized fixture tests bring the expected count to 431. No engine source or dependency changes in this checkpoint.

| Gate | Evidence and disposition |
|---|---|
| 4E.1 Registry | `phase4-unified-inventory.md` lists 172 explicit names; original master list reconciliation remains open. The supplied V1 blueprint gives a phase sequence, not the expanded 4E master list. |
| 4E.2 Pipeline | `packages/engine/src/pipeline.ts` integrates input validation, parsing, authentication, routing, Exchange, identity, vendor and metadata analysis, detection, risk and report validation. |
| 4E.3 Evidence | `src/schemas/report.ts` checks evidence references, header normalization, trust and risk consistency. Not a cryptographic authenticity guarantee or complete recomputation of derived fields. |
| 4E.4 Limits | `src/limits.ts` and existing limits/hardening/security tests cover bounded input and output; no new performance benchmark run. |
| 4E.5 Privacy | Static inspection of engine source found no fetch, XMLHttpRequest, WebSocket, sendBeacon, localStorage, sessionStorage or indexedDB references. PostalMime imports are decodeWords and addressParser only. This is not a runtime network or storage audit of dependencies or the future UI. |
| 4E.6 Documentation | Existing source URLs in Exchange/vendor analyzers retained. No fresh official-document revalidation performed. Open. |
| 4E.7 Fixtures | Seven sanitized sample-derived fixtures, not verbatim production captures. Added raw/EML equivalence, JSON round-trip and body non-retention assertions for each. Pending execution. |
| 4E.8 Quality | No new dependencies; changed test file transpiles without syntax diagnostics. Full typecheck, lint, build and dependency audit pending. |
| 4E.9 Documentation | Coverage inventories and Phase 4D acceptance document retained; this audit records residual gaps. |
| 4E.10 Acceptance | Open until local verification and remaining registry, documentation and privacy gates are resolved. |

## Local verification

Run `pnpm typecheck`, `pnpm test`, `pnpm build`, and `pnpm lint`. Expected 431 tests in 21 files. pnpm is unavailable in the authoring environment. Do not label this archive a completed Phase 4 release on the basis of syntax inspection.

## Residual scope

The supplied Instructions require browser-only processing, no transmission, reported-versus-independent distinctions, unknown Exchange codes left unknown, input limits, and raw evidence preservation. The V1 blueprint also requires safe rendering/export, deployment and rollback, which are later V1 phases. The current web workspace contains only a package manifest; browser runtime acceptance is not possible here. Phase 4D residual limitations remain in `phase4d-acceptance.md`. No speculative vendor mappings are added.

## Follow-up reconciliation

Owner reported 431 tests passing. See `phase4e-source-reconciliation.md` for blueprint and sample-name reconciliation; expanded master list remains open.

## Sample extension disposition follow-up

All 36 unlisted lexical candidates have explicit conservative capture dispositions in `phase4e-sample-dispositions.md`. No engine changes or new tests. Original expanded master registry, official documentation and runtime audit remain open.

## Runtime guard and mixed-load follow-up

Added two tests to `security.audit.test.ts`: common network API tripwires during analysis of URL-bearing headers, and mixed contention across 901 headers with output cap assertions. Expected total 433 tests across 21 files. These are pending local execution; they do not establish dependency-wide network isolation, browser privacy, or timing/memory budgets. No production code or dependency changes.

For dependency advisory review, run `pnpm audit --prod` and `pnpm audit` in a network-enabled development environment (never from the production analyzer). Review advisory applicability and lockfile paths before changing dependencies. Record results and versions; an unavailable registry is not a clean audit. The original master list and official documentation revalidation remain open.

## Owner verification and performance diagnostic

Owner reports 433 passing tests across 21 files, successful typecheck/build/lint, and both `pnpm audit --prod` and `pnpm audit` returning “No known vulnerabilities found”. These are owner-reported results for the runtime-guards baseline, not independently reproduced audit logs. No dependency changes in this follow-up.

Added an opt-in synthetic mixed-load benchmark (1,000 headers, two warmups, ten measured runs). Default suite adds one skipped test in one new file. Run from repository root in PowerShell:

```powershell
$env:HEADERGUARD_BENCHMARK = '1'
pnpm --filter @headerguard/engine exec vitest run tests/phase4-performance.test.ts
Remove-Item Env:HEADERGUARD_BENCHMARK
```

Record Node version, machine specifications, median and maximum latency, and heap delta. Heap delta is not peak memory or a leak measurement; GC affects it. No timing threshold is asserted because no approved performance budget exists. Benchmark not executed in authoring environment. Registry and official documentation gates remain open.

## Owner-reported benchmark execution

Owner confirmed standard verification successful (433 passing regression tests, one opt-in benchmark). Node v22.21.0; mixed-1000; 10 measured samples; median 20.6705 ms; maximum 33.644 ms; heap delta 22,989,488 bytes (21.92 MiB). Hardware unspecified. Diagnostic execution completed; no approved performance threshold or peak-memory measurement. Prior owner-reported dependency audits remain applicable to unchanged lockfile.

See `phase4e-documentation-review.md` for targeted official-source revalidation. This is not exhaustive registry validation.

Standards follow-up: Apache default tagging, RFC 8058 and RFC 8601 selected branches reviewed; RFC 5322 reference retrieved and singleton heuristic limitations recorded. See phase4e-documentation-review.md. No engine changes.

## Trace cardinality correction

DET-019 now excludes Return-Path alongside Received and resent fields, consistent with the previously reviewed RFC 5322 trace-block limitation. Two regression tests cover repeated Return-Path and retained From singleton detection. Expected 435 passing regression tests plus one opt-in benchmark; local verification pending. No dependency or risk algorithm changes. Original expanded registry and exhaustive documentation review remain open.

## Consolidated owner verification

Owner confirmed the 435-test trace-cardinality baseline and standard local verification. Current gate dispositions and required scope decision are in `phase4-release-acceptance.md`, which supersedes historical pending-test statements.


## Final owner decision (2026-12-19)

Option B approved: scoped Phase 4 engine acceptance with documented limitations. See `phase4-release-acceptance.md` for the controlling final disposition. Earlier pending acceptance statements are historical. No technical limitation is removed by this decision.
