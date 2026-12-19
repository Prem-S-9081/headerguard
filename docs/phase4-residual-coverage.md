# Phase 4E-H2 — Residual branch hardening

Baseline: owner-reported 445 passing tests, 97.81% statements, 94.76% branches, 100% functions, 99.42% lines. H2 adds nine tests; expected 454 passing, one opt-in benchmark skipped. Actual execution and coverage pending. No production changes or dependencies.

## Branch dispositions

- Risk assessor: null correlation fallback and strongest finding replacement tested. The empty-group guard is unreachable under ordinary construction: every Map entry is created with one finding and never emptied. Retain guard.
- Addresses: dependency exception and nested-group depth guard tested using dependency fault injection; this does not assert that real PostalMime emits nested groups. Domain character rejection remains subject to dependency normalization.
- Routing: nonfinite delay guard tested by injecting a Date.parse failure after parsing; not a claim that normal RFC date parsing emits invalid ISO strings.
- Input: decoded character cap, LF-only boundary with leading blanks, and isolated mbox marker tested. Byte end guard is redundant under current scan bounds: blank offset is below start + cap + 1, and no-blank oversized input is rejected before end assignment. Raw text character cap is enforced by schema before normalization. Empty schema issue list is defensive; no artificial schema mutation added.
- Authentication: oversized property key omitted with diagnostic and no trust upgrade.
- Shared syntax: malformed delimiters, escaped comments, protected delimiters and invalid mailbox domains tested.
- Detection rules: reviewed evidence reference matching and trusted-boundary branch in DET-001; no synthetic trusted assertion introduced merely for coverage. Other residual detection branches are not exhaustively reviewed in this increment.

Targets (98% statements, 97% branches, 95% per selected file) remain proposed, not acceptance requirements. Reconcile measured results before release. Existing offline, evidence, risk and registry limitations remain unchanged.
