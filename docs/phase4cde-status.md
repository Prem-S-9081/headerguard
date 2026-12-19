# Consolidated Phase 4C–4E work in progress

Baseline: phase4b-final-hardening, 332 tests reported passing by the user. This increment is not a final release.

## Coverage

The metadata registry in `src/metadata/index.ts` is the authoritative list of new capture names. Infrastructure/client, threading, list, MIME and delivery headers are captured as bounded reported text with original evidence. Received, Return-Path and Message-ID overlap existing analyzers intentionally for categorization only; no second semantic parser is introduced. No URL is opened, no body or attachment is analyzed, and no IP ownership or client identity is inferred. Encoded, empty, oversized or incomplete values are opaque. Structured MIME parameters, message-ID grammar, list URI grammar, IP validation and transport-specific semantics remain outstanding.

## Detection

DET-009 groups explicit positive SpamAssassin, SES and AMP reports at low severity and confidence. DET-010 detects opposing SES results for the same scan type. Both use the existing exchange correlation group; numeric scores are excluded. Existing DET-001–008 and risk assessor are unchanged. Further cross-header, manipulation, timestamp and impersonation coverage remains outstanding. Vendor documentation was not independently revalidated in this increment.

## Integration and audit

Optional metadata section in schema 1.0; older strict consumers may reject new reports. Evidence references and reported text are checked against parsed headers. Five regression tests added; not executed. Dependency installation blocked by Corepack registry access. No dependencies added. Full master registry reconciliation, production fixture rerun, runtime privacy verification, adversarial resource testing and final acceptance audit remain outstanding. Do not treat this archive as a completed Phase 4 release.

## Follow-up checkpoint

Added conservative structured extraction for reported IP addresses, simple message/content IDs, MIME version, media type/disposition tokens, transfer encoding and the exact one-click unsubscribe marker. No MIME parameters, URL resolution or ownership claims. Metadata schema accepts optional extracted fields and report validation checks category and extracted values against source headers. Three additional regression tests added (340 expected total, not executed). Full Phase 4C–4E remains incomplete.

## Metadata and detection hardening checkpoint

Added simple bounded threading identifiers, List-ID and Auto-Submitted extraction. Report validation now rejects promotion of opaque metadata to reported status. DET-011 reports repeated singleton metadata; DET-012 reports an exact one-click marker without a recognized HTTPS target, excluding known incomplete input. Both are informational and use the header-structure correlation group. Four synthetic regression tests added (344 expected total, not executed). No new dependencies or schema properties. Full RFC grammar, documentation validation, complete master registry and final acceptance remain outstanding.

## Cross-header and evidence checkpoint

DET-013 detects opposite explicit SpamAssassin-compatible verdicts, not score disagreements; low severity and exchange correlation. DET-014 reports Unicode bidi formatting controls in sender/subject display text, informational only. Report schema rejects forged or repeated finding evidence references. Three synthetic tests added; 347 expected total, not executed. No new dependencies or serialized properties. Older reports containing inconsistent finding evidence are now rejected. Documentation validation, complete registry reconciliation and final acceptance remain outstanding.

## Delivery metadata follow-up
User verified 347 tests. Added conservative rfc822 recipient and content-language list extraction with two synthetic tests (349 expected). No delivery or language identity verification. Full RFC grammar and final acceptance remain outstanding.

## Envelope and list follow-up
User verified 349 tests. Added simple envelope mailbox extraction and bounded list URI scheme/count extraction, plus three synthetic tests (352 expected). No URI resolution or delivery verification. Existing reports with empty fields for newly interpreted headers may fail current strict evidence revalidation. Added a metadata coverage index; full master reconciliation and final audit remain outstanding.

## Consistency hardening
User verified 352 tests. DET-012 now requires the shared list parser to recognize the list before accepting an HTTPS target. DET-015 reports exact self-references in syntactically supported threading headers only when one Message-ID is present. Informational severity, existing header-structure correlation. Three synthetic tests added (355 expected). No new dependencies or schema properties. Full URI validation, remaining detection coverage, documentation reconciliation and final audit remain outstanding.

## Notification metadata
User verified 355 tests. Added simple notification mailbox extraction and two synthetic tests (357 expected, not executed). No receipt or delivery verification. Existing serialized empty fields for these headers may fail strict revalidation. Final acceptance remains outstanding.

## Metadata schema compatibility
User verified 357 tests. Metadata extracted-field validation is now order-independent and permits legacy empty or omitted extraction; nonempty extraction must match all expected keys and values. This validates supplied claims, not completeness. Three synthetic regression tests added (360 expected, not executed). No new schema properties or dependencies. Remaining detection, registry reconciliation and final audit are outstanding.

## List consistency and resource boundaries
User verified 360 tests. Extended informational DET-011 to list control headers, distinguishing repeated headers from multiple URI targets in one header. Added four synthetic regression tests for duplicate evidence, multiple targets, metadata header-count exhaustion and suppression of absence inference on incomplete input (364 expected, not executed). No schema or risk changes. Documentation revalidation and final acceptance remain outstanding.

## Infrastructure consistency
User verified 364 tests. Added conservative host/HELO extraction and informational DET-016 for differing IPv4 assertions within the same originating-IP header name. IPv6 comparisons are intentionally excluded to avoid equivalent textual representation false positives. Three synthetic tests added (367 expected, not executed). No dependencies or schema properties added. No ownership or trust inference. Full acceptance remains outstanding.

## IPv6 consistency
User verified 367 tests. Added DET-017 with canonical IPv6 comparison, including embedded IPv4 forms, restricted to the same header namespace. Informational severity; no ownership inference or risk changes. Three synthetic tests added (370 expected). Full acceptance and documentation validation remain outstanding.

## Risk report consistency
User verified 370 tests. Report validation now checks unique finding IDs, categorical classification, contributor IDs and correlation membership against the existing risk assessor. No risk algorithm or serialized properties changed. Four synthetic tests added (374 expected, not executed). Older reports inconsistent with the current assessor may be rejected. This checks internal consistency, not authenticity of findings or narrative text. Full registry reconciliation, documentation validation and final acceptance remain outstanding.

## Parsed evidence integrity
User verified 374 tests. Added validation of header positions, normalized names, unfolded values, lookup indices (excluding __proto__ for Zod compatibility), and risk confidence. Four synthetic tests added (378 expected, not executed). No schema properties or dependencies added. This does not authenticate raw input or validate all derived fields. Final acceptance remains outstanding.

## Unified implementation inventory
User verified 378 tests across 21 files. Added a unified explicit-header inventory combining existing coverage matrices and baseline source inspection. Documentation only; no engine or test changes. This does not reconcile the original master list or independently validate vendor documentation. Final acceptance remains outstanding.

## Additional transport metadata
Added conservative Precedence token and Return-Path reverse-path extraction (including null path), with two regression tests. Expected 380 tests; not executed. No delivery, sender authenticity or risk inference. Complex mailbox syntax remains capture-only. Full acceptance remains outstanding.

### MIME charset increment
Conservative bounded parameter scanning extracts reported charset only, suppressing extraction for duplicate or malformed parameters. Existing media-type-only reports remain accepted. No attachment, filename, body, or boundary interpretation. Three new regression tests; expected 383 tests, full suite pending local verification.

### MIME declaration presence increment
- Reports syntactically plausible multipart boundary presence and nonempty simple filename parameter presence, never their values in structured fields. Raw evidence remains unchanged.
- Legacy MIME fields remain accepted; supplied fields must match evidence.
- Four regression tests added; expected total 387. Full suite pending local verification.
- Extended filenames, body validation and final Phase 4 acceptance remain outstanding.

## Phase 4C registered-scope closure candidate
User verified 387 tests after correcting the old filename assertion; that correction is included here. Remaining free-form client, thread-topic and content-description headers now have explicitly reported text fields. Thread-Index recognizes canonical base64 syntax only, not proprietary semantics. Received remains raw in metadata and is interpreted by the existing bounded routing analyzer. Both coverage inventories updated. All 40 currently registered metadata names have an explicit handling policy; this is not proof of original master registry completeness. Four new tests (391 expected). Full suite, official documentation and master reconciliation remain pending. No new dependencies or network operations.

### Phase 4D consolidated detection checkpoint

Added DET-018 (same-namespace hostname conflicts), DET-019 (singleton message field repetition), and DET-020 (same-reporter, same-domain opposing DMARC assertions). All are informational, retain evidence, and use existing correlation groups. Six regression cases cover positive and negative examples. Expected suite: 397 tests; full execution pending. No dependencies or risk algorithm changes.

Coverage reconciliation: cross-header consistency DET-003/006/010/012/013/015–020; impersonation DET-002/003/008; authentication DET-001/003/005/007/020; routing DET-004/016–018; vendor DET-006/009/010/013; manipulation DET-014/015/019; duplicate/malformed DET-005/011/019. Risk remains categorical and non-additive. These are conservative subsets, not exhaustive detection of phishing, malware, spoofing or obfuscation. Official registry reconciliation, broader adversarial validation and final acceptance remain open.

### Additional Phase 4D detection
DET-021 compares explicit SpamAssassin and SES spam verdicts only; DET-022 reports opposing AMP verdicts without assuming the same attachment; DET-023 reports invisible spacing controls in display text. All are informational and retain existing correlation groups. Six regression tests added; full local verification pending. Phishing semantics and comprehensive impersonation remain outstanding.

### DET-024 same-domain mailbox consistency
Adds an informational comparison of simple explicit mailbox display names and unique From addresses, ignoring case-only local-part differences. Aliases are not resolved. Three regression tests added; full verification pending.

## DET-025: reported Exchange threat categories
Informational aggregation of existing documented CAT threat categories. NONE and other categories are not negative phishing verdicts. No new vendor mappings or trust upgrades. Three regression tests; expected 409 tests, full verification pending.

### Phase 4D adversarial checkpoint (409-test baseline)
- Added four regression cases for bounded evidence, repeated informational assertions, scan-type separation, and non-additive correlated positive scans.
- Reduced cross-vendor spam comparison to first observations per vendor/polarity, preserving first-match evidence ordering.
- No comparable explicit negative phishing verdict is currently mapped; spam/virus PASS and CAT:NONE must not be treated as such. Cross-vendor phishing reconciliation remains unsupported pending documented comparable semantics.
- Expected 413 tests; full local verification pending. No new dependencies or risk changes.

### SPF consistency increment
DET-026 compares explicit SPF pass/fail assertions for the same reported authentication service and envelope domain. Informational only; different IPs or processing stages may explain disagreement. Three regression tests added. Expected 416 tests; full verification pending. Explicit negative phishing mappings remain unavailable in the current registry.

## Phase 4D acceptance candidate
DET-027 and DET-028 added; five regression tests; 421 expected. See phase4d-acceptance.md for residual gaps.

### Phase 4E report evidence integration
Owner confirmed 421 tests. Added authentication reporter/evidence checks, routing evidence/index/duplicate checks and offline trust checks for authentication, routing and Exchange. Three regression tests; 424 expected. This validates references, not the correctness of every derived interpretation. Legacy reports asserting trusted boundaries are rejected. Full suite pending; original registry reconciliation and documentation validation remain open.

### Phase 4E integrated fixture acceptance checkpoint
Owner confirmed 424 tests. Added seven fixture-based raw/EML equivalence and JSON round-trip tests with a private body sentinel. Expected 431 tests; not executed here. See phase4e-acceptance.md for the audit and open gates.

## Phase 4E source reconciliation

Owner reported 431 tests passing. Reconciled explicit blueprint names and lexical sample candidates against inventory; see `phase4e-source-reconciliation.md`. Documentation only; no test count change.

## Sample extension disposition follow-up

All 36 unlisted lexical candidates have explicit conservative capture dispositions in `phase4e-sample-dispositions.md`. No engine changes or new tests. Original expanded master registry, official documentation and runtime audit remain open.

### Phase 4E runtime guard follow-up

Owner verified 431 tests. Added two runtime regression tests for common network API tripwires and mixed header contention. Expected 433 tests; full execution pending. See Phase 4E acceptance audit for limitations.

### Phase 4E performance diagnostic
Owner verified 433 tests and clean production/full dependency audits. Added opt-in mixed 1,000-header benchmark; no production or dependency changes. Default expected 433 passed and one skipped across 22 files. See phase4e-acceptance.md for execution and limitations.

## Targeted documentation and benchmark follow-up

Owner-reported benchmark results recorded in phase4e-acceptance.md; targeted official source review in phase4e-documentation-review.md. No production or test changes. Remaining gates: original master list, broader documentation review, final acceptance.

Phase 4E standards follow-up: selected Apache/RFC source comparisons recorded in documentation review. No production or test changes; 433 owner-verified regression tests remain baseline.

## Trace cardinality correction

DET-019 now excludes Return-Path alongside Received and resent fields, consistent with the previously reviewed RFC 5322 trace-block limitation. Two regression tests cover repeated Return-Path and retained From singleton detection. Expected 435 passing regression tests plus one opt-in benchmark; local verification pending. No dependency or risk algorithm changes. Original expanded registry and exhaustive documentation review remain open.

## Consolidated release candidate

Owner verified the 435-test baseline. See `phase4-release-acceptance.md` for current acceptance gates and unresolved scope decision.


## Final owner decision (2026-12-19)

Option B approved: scoped Phase 4 engine acceptance with documented limitations. See `phase4-release-acceptance.md` for the controlling final disposition. Earlier pending acceptance statements are historical. No technical limitation is removed by this decision.
