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
