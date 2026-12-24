# Phase 4R-D — HG-SEC-004

Schema 3.1 requires `parsed.limitReasons` and `completeness`. Parser limit reasons are a bounded set independent of diagnostic storage. Header count/value, address count/value, diagnostic saturation and derived-value truncation are recorded. Diagnostic saturation is conservatively treated as incomplete analysis. `complete` means no tracked parser limit was encountered, not authenticity, safety, or exhaustive analyzer coverage. Malformed syntax, encoding uncertainty and analyzer-specific caps remain separate limitations; review in 4R-E/F.

Report output is independent: omission of metadata/vendor sections requires corresponding reasons and explicit partial-report warnings. Risk classification and contributors are unchanged by completeness; summary and limitations disclose incomplete evidence. Schema checks enforce internal consistency, not authenticity of externally supplied reports. Schema 3.0 reports must be regenerated; undisclosed optional-section omissions are rejected in 3.1. Existing limits and original third-party tests are unchanged.

Verification candidate: run typecheck, build, lint, completeness tests, full suite, audit and H4E harness. Runtime verification is pending.
