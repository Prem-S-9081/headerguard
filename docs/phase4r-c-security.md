# Phase 4R-C candidate

Targets HG-SEC-002, 003 and 006. Single-field mailbox collections are compared by exact domain membership; duplicate fields remain ambiguous. Multiple authors are informational DET-003, not proof of spoofing. Unicode host conversion uses local WHATWG URL parsing with a synthetic suffix and restricted input, not DNS or network access. Shared domain validation remains unchanged. Unsupported identities are not guessed. Display-name checks cover standalone and angle-bracketed explicit mailboxes; arbitrary prose, internationalized local parts, comprehensive IDNA syntax and confusable detection are outside this candidate's coverage. DET-029 remains unchanged. Schema 3.0 and existing limits remain unchanged.

Original third-party tests retained unchanged. Eight identity unit tests added. Runtime verification pending. Phase 4R-D and E remain open. No release approval.
