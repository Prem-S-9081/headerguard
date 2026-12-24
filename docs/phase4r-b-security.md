# Phase 4R-B — HG-SEC-001 remediation candidate

Baseline: fa67462bd158ecafb344ddbaf9318de50c007c3c. Status: implementation candidate, pending execution and acceptance.

Report schema 3.0 removes EmailAddress.raw. Resolve original evidence via parsed.headers[address.sourceHeaderIndex].rawValue (or unfoldedValue for unfolded text). References must point to the corresponding address field. Version 2.1 reports are not accepted; regenerate locally from original input. The engine's pre-existing parser truncation limits still apply.

The 2 MiB compact JSON UTF-8 budget and all input limits remain unchanged. If the complete report exceeds the budget, the engine attempts to omit only optional metadata and vendor observation sections, retaining all parsed evidence, findings, authentication, routing, Exchange and risk contributors. The report and risk limitations disclose omission; risk summary is marked partial. Findings are evaluated before omission. If mandatory evidence cannot fit, REPORT_TOO_LARGE remains the safe outcome. This does not guarantee a partial report for every oversized input. Broader completeness semantics remain Phase 4R-D.

Existing address amplification rejection assertions are intentionally replaced by successful bounded analysis assertions. Schema version assertions are updated. Genuine oversized schema rejection remains tested. Additional tests cover Unicode evidence, address references and the partial-report policy under an injected smaller budget. Original third-party tests remain unchanged.

Verification required: typecheck, build, lint, targeted report-budget and original reproduction tests, full engine suite, H4E acceptance harness, dependency audit and CI. Expected original reproduction outcome: one pass and six known failures. No runtime tests executed in the authoring environment.
