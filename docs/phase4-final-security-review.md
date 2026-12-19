# Phase 4E-H3 — bounded final security review

Status: candidate, pending owner runtime verification and release decision. H2 owner output confirms 454 passing, one opt-in benchmark skipped, 4/4 uncached tasks, 98.37% statements, 95.46% branches, 100% functions, 99.50% lines. Risk and residual test hashes match the corrected H2 archive. H3 adds five tests (459 expected passing); no production or dependency changes.

## Residual dispositions (H2 reported locations)

| Location | Disposition |
|---|---|
| risk/assessor.ts:64 | Unreachable under ordinary construction: groups initialized nonempty, never emptied. Retain. |
| parser/addresses.ts:23,47 | Fault injection for invalid domain and missing address; checks null identity and diagnostics. Does not prove real dependency emits these forms. |
| input/handler.ts:27,96 | Raw LF body exclusion test, including NUL in excluded body. |
| input/handler.ts:81 | Binary EML header test. |
| input/handler.ts:40,78 | Defensive empty schema issue fallback; byte guard redundant under bounded scan as documented in H2. Retain. |
| authentication/analyzer.ts:38 | Test whitespace before equals with attached value; no trust upgrade. |
| detection/rules.ts:54,72,269–271 | Direct analyzer contract test for mismatched evidence and unrelated/missing diagnostic references. |
| detection/rules.ts:103–107 | Trusted-boundary branch not produced by current offline pipeline; retain, do not simulate trust as an end-to-end feature. |
| detection/rules.ts:230 | Missing predecessor guard; retain for incomplete direct analyzer inputs. |
| detection/rules.ts:346–349 | Malformed compound tag rejection; optional tag fallbacks defensive after preceding null-tag check. |
| detection/rules.ts:405,416,448,544,565,636 | Optional vendor list defaults support direct callers; pipeline supplies list. H3 direct contract test omits list. Individual predicate alternatives not exhaustively tested. |
| detection/rules.ts:534 | Repeated DMARC vote handling; prior conflict suppression retained; exact uncovered predicate requires branch-level report. |
| detection/rules.ts:639 | Reverse polarity SES virus FAIL / AMP clean test; informational finding only. |
| shared/header-syntax.ts:51,53 | Defensive array-index defaults after split; normal split always has first element and validated two-piece case has second. |
| shared/header-syntax.ts:72 | Encoded compound decoding guards retained; exact uncovered alternative not identified from text report. |

Text coverage locations do not identify individual branch arms. Other modules and individual predicates are not exhaustively reviewed; no assertion of complete reachable-branch coverage or absence of vulnerabilities. Proposed 97% overall and 95% selected-file targets are not mandatory gates. Existing Option B limitations remain. No browser privacy certification. No new external documentation review.

## Closure

Run targeted tests, full uncached typecheck/test/build/lint and coverage. Reconcile expected count and record actual coverage before owner acceptance. No further coverage-only iteration recommended unless tests reveal defects or a specific unresolved security behavior. Authoring environment lacks pnpm; runtime and full typecheck not reproduced here. Git staging/commit/push not performed.
