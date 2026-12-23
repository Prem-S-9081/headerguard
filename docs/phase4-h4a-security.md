# Phase 4 H4A — targeted parser remediation candidate

Baseline: supplied H3 archive; owner-reported commit 9271a93d937261e0057d2a45a30908e8b5c162e3. Archive equivalence to that commit has not been established.

## Changes

- HG-001: greedy authentication property and ARC verdict capture, trailing whitespace trim, explicit rejection of embedded ECMAScript line terminators to preserve prior dot-capture behavior. No trust or risk policy changes.
- HG-002: skip tokenization for malformed scans and skip prefix extraction when routing fields cannot be used. Preserve raw evidence and diagnostics.
- Retain the four supplied regression tests (rename suite to avoid claiming proven linearity); add six semantic tests for valid DKIM, duplicate ARC, oversized properties, Unicode line separators, malformed routing, valid routing and evidence.

## Verification

The supplied patch applied cleanly to H3 before refinements. TypeScript transpileModule returned zero diagnostics for all three changed TypeScript files; this is not a full typecheck. A standalone Node 22.16.0 regex comparison passed 135 selected cases. Isolated revised property regex probes at 8k/16k/32k/64k spaces averaged approximately 0.008/0.022/0.044/0.078 ms over 100 calls each. These are not end-to-end benchmarks or proof of worst-case linearity.

Full tests, typecheck, build, audit and end-to-end timing remain pending on the owner environment (pnpm/dependencies unavailable here). Expected count if all tests pass: 469 passing, one existing skipped benchmark. The 1500 ms budget is inherited from the reviewer, provisional and hardware dependent. Scaling probes and enforceable process timeouts remain follow-up work; a synchronous timing assertion cannot interrupt a stall.

## Local acceptance

From clean Phase 4 feature branch, run git apply --check on the H4A patch, then git apply. Run pnpm install --frozen-lockfile, pnpm --filter @headerguard/engine exec vitest run tests/redos.regression.test.ts, pnpm exec turbo run typecheck lint build test --force, pnpm --filter @headerguard/engine exec vitest run --coverage, and pnpm audit. Inspect git diff --check and git status --short. Do not commit until results reviewed.

HG-003 through HG-008 remain outside H4A. No dependencies, schema, CI or risk policy changes. H4A is a candidate, not accepted remediation; Phase 5 remains on hold.
