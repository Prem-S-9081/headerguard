# SR-001: analyzer completeness (schema 3.3)

Analyzer callbacks report actual collection overflow independently of textual notes. Authentication examines up to the first additional usable result, rather than treating an exact count as overflow. Existing retained finding and hop limits are unchanged. The report validator replays bounded analyzers from retained parsed evidence to reconcile reason identifiers, including when optional sections are omitted. This adds processing overhead; rerun H4E and benchmark before acceptance.

## Limit inventory and scope

- Parser: existing structured reasons retained.
- Routing: hop collection overflow tracked. Unsupported or oversized individual trace fields remain unknown with raw evidence retained; not a claim of complete semantic interpretation.
- Authentication: finding overflow and property count/value overflow tracked. Malformed syntax, ambiguous properties, unsupported ARC instances and verdicts remain diagnostic/unknown states.
- Exchange: entry collection overflow tracked even when priority replacement occurs.
- Detection: finding collection overflow tracked; evidence-reference caps limit representative references, not the rule evaluation contract.
- Identity: bounded by parser address counts and authentication finding counts; unsupported mailbox forms and ambiguous headers remain limitations.
- Metadata and vendors: at most one observation per retained header, so their observation caps cannot exceed the parser header cap. Unsupported/oversized fields are intentionally opaque with raw evidence retained; optional observation omission is a separate report-output status. Vendor test-list limits reject structured interpretation rather than returning a truncated list.
- Risk: bounded correlation-group and rationale presentation, strongest groups selected first; findings remain in the report. Existing limitations disclose group omission.
- Report: existing byte budget and optional-section omission semantics unchanged.

`complete` means no tracked collection or parser limit was exceeded, not exhaustive interpretation, authenticity, or absence of threats. Individual unsupported field interpretations are not certified by this contract. Schema 3.3 adds five reason identifiers; strict 3.2 consumers must migrate. No dependency or resource-limit changes. Runtime verification and independent review pending.
