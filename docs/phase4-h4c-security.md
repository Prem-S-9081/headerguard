# H4C security candidate

- HG-004: DET-029 surfaces Unicode and A-label-like sender, reply and return-path domains as informational evidence. It is not an IDNA validator or a comprehensive Unicode confusable detector; no ownership, intent or trust is inferred. ASCII lookalikes and unsupported address syntax remain outside scope.
- HG-005: input filenames must be portable basenames. Reject empty names, path and Windows reserved characters, device names, surrounding whitespace, trailing dots, control/format characters and isolated surrogates. Null remains allowed. This does not validate attachment names or authorize filesystem writes.
- HG-008: owner-approved DET-025 low severity, low confidence, existing Exchange correlation. Repeated assertions do not add risk. No independent verification.

Six new regression tests and two existing expectation updates. Expected 479 passing and one skipped, subject to local verification. No dependency or schema-version changes. Full runtime tests not executed in the preparation environment.
