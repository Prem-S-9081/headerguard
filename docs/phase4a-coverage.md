# Phase 4A — incremental Microsoft coverage

This increment recognizes 23 additional candidate header names (EXTRA_HEADERS in the Exchange analyzer). Except for the two enhanced-filtering headers, entries are opaque and unknown; recognition does not establish provenance. Existing report schema and detection rules are unchanged. Generic parser decoding remains available separately. No proprietary mailbox delivery, ATP, latency, tenant, or safety-tip value grammar is claimed validated.

Sources reviewed:
- https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo — IPV CAL/NLI.
- https://learn.microsoft.com/en-us/defender-office-365/anti-spam-policies-troubleshooting — CAT NONE example and X-CustomSpam.
- https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/enhanced-filtering-for-connectors — exact enhanced filtering header names (no Organization prefix), reported source information.
- https://learn.microsoft.com/en-us/defender-office-365/step-by-step-guides/how-to-handle-false-positives-in-microsoft-defender-for-office-365 — RuleID and CAT NONE.

Remaining: validate candidate names and value grammars with official documentation or sanitized fixtures; expand CAT/SFTY mappings after reviewing complete tables; test full pipeline and resource contention; no new risk rules in this increment. Six synthetic tests added; expected total 273, not verified here.
