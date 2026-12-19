# Phase 4A — incremental Microsoft coverage

This increment recognizes 23 additional candidate header names (EXTRA_HEADERS in the Exchange analyzer). Except for the two enhanced-filtering headers, entries are opaque and unknown; recognition does not establish provenance. Existing report schema and detection rules are unchanged. Generic parser decoding remains available separately. No proprietary mailbox delivery, ATP, latency, tenant, or safety-tip value grammar is claimed validated.

Sources reviewed:
- https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo — IPV CAL/NLI.
- https://learn.microsoft.com/en-us/defender-office-365/anti-spam-policies-troubleshooting — CAT NONE example and X-CustomSpam.
- https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/enhanced-filtering-for-connectors — exact enhanced filtering header names (no Organization prefix), reported source information.
- https://learn.microsoft.com/en-us/defender-office-365/step-by-step-guides/how-to-handle-false-positives-in-microsoft-defender-for-office-365 — RuleID and CAT NONE.

Remaining: validate candidate names and value grammars with official documentation or sanitized fixtures; expand CAT/SFTY mappings after reviewing complete tables; test full pipeline and resource contention; no new risk rules in this increment. Six synthetic tests added; expected total 273, not verified here.

## Increment 2
- Microsoft Learn message-headers-eop-mdo documents the additional CAT categories and SFTY 9.19/9.20/9.25. CAT denotes a policy category, not an independently verified threat.
- https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-policies-about documents X-MS-Exchange-EnableFirstContactSafetyTip: Enable. This is a reported request, not verified display.
- Tenant UUID and latency syntax are recognized based on supplied samples; no semantic verification or numeric latency calculation. Malformed values remain opaque.
- CAT:NONE fixture expectation carries forward the user-verified Increment 1 correction; current Microsoft CAT table does not list NONE, so its existing documentation status needs separate review.
- Mailbox delivery, ATP properties and Focused Inbox remain opaque pending authoritative value documentation. No schema or risk changes.

## Increment 3
Rechecked CAT, SFTY, IPV and SFV against the Microsoft message header table above. CAT:NONE is shown in official troubleshooting examples and false-positive guidance, not enumerated in the main table; its interpretation is limited to reported category context, never safety. Source: https://learn.microsoft.com/en-us/defender-office-365/anti-spam-policies-troubleshooting and https://learn.microsoft.com/en-us/defender-office-365/step-by-step-guides/how-to-handle-false-positives-in-microsoft-defender-for-office-365.
Mailbox delivery colon-separated fields and ATP pipe-separated tokens are syntax-only extractions, retaining original entries and unknown interpretations. Focused Inbox candidate remains unknown. Alternate ReportUntrusted spelling is observed in Microsoft Q&A, not a normative specification. Untrusted headers remain excluded from DET-006 comparison; ordinary header provenance is also indeterminate. Enhanced filtering values remain reported metadata, not validated IP identities. No schema or risk changes. Seven synthetic tests added; expected 287, not executed locally. Full candidate name and grammar validation remains outstanding.

## Audit correction coverage matrix

All names are case-insensitive; all provenance remains indeterminate. Candidate means recognition only, not confirmed vendor attribution. Tests are proposed until executed.

| Header | Evidence status | Support | Source / tests |
|---|---|---|---|
| `x-forefront-antispam-report` | Documented | Reported interpretation | Microsoft message-headers-eop-mdo; Exchange and pipeline tests |
| `x-microsoft-antispam` | Documented | Reported interpretation | Microsoft message-headers-eop-mdo; Exchange and pipeline tests |
| `x-ms-exchange-organization-scl` | Baseline | Structured | Existing Exchange tests; main Microsoft table for compound headers and SCL |
| `x-ms-exchange-organization-pcl` | Baseline | Structured | Existing Exchange tests; main Microsoft table for compound headers and SCL |
| `x-ms-exchange-organization-network-message-id` | Baseline | Structured | Existing Exchange tests; main Microsoft table for compound headers and SCL |
| `x-ms-exchange-organization-authas` | Baseline | Structured | Existing Exchange tests; main Microsoft table for compound headers and SCL |
| `x-ms-exchange-organization-authsource` | Baseline | Structured | Existing Exchange tests; main Microsoft table for compound headers and SCL |
| `x-microsoft-antispam-mailbox-delivery` | Candidate | Syntax only | Synthetic regression tests; grammar not authoritative |
| `x-ms-exchange-atpmessageproperties` | Candidate | Syntax only | Synthetic regression tests; grammar not authoritative |
| `x-forefront-antispam-report-untrusted` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-forefront-antispam-reportuntrusted` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-microsoft-antispam-untrusted` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-transport-endtoendlatency` | Candidate | Syntax only | Synthetic regression tests; grammar not authoritative |
| `x-ms-exchange-organization-bulkcategory` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-organization-messagedirectionality` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-crosstenant-id` | Candidate | Syntax only | Synthetic regression tests; grammar not authoritative |
| `x-ms-exchange-crosstenant-authas` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-crosstenant-authsource` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-skiplistedinternetsender` | Previously documented | Reported interpretation | Earlier references above; not rechecked in this audit |
| `x-ms-exchange-externaloriginalinternetsender` | Previously documented | Reported interpretation | Earlier references above; not rechecked in this audit |
| `x-ms-exchange-organization-bypassfocusedinbox` | Candidate | Syntax only | Synthetic regression tests; grammar not authoritative |
| `x-ms-exchange-organization-safetytip` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-office365-filtering-correlation-id` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-traffictypediagnostic` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-organization-spamdiagnosticmetadata` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-organization-safelinksversion` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-exchange-antispam-report-cfa-test` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-microsoft-antispam-message-info` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-exchange-antispam` | Candidate | Opaque | No authoritative name validation in this audit |
| `x-ms-exchange-enablefirstcontactsafetytip` | Previously documented | Reported interpretation | Earlier references above; not rechecked in this audit |
| `x-customspam` | Documented | Reported interpretation | Microsoft message-headers-eop-mdo; Exchange and pipeline tests |
| `x-ms-exchange-organization-ruleid` | Candidate | Opaque | No authoritative name validation in this audit |

ARC field grammar remains unknown; no chain validation is inferred. Priority buckets retain core entries before opaque metadata; retained entries preserve input order. Six new pipeline tests.
