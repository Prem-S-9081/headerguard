# Phase 4E — targeted official documentation review

Reviewed 2026-12-19. Public documentation only; no message data transmitted. Scope: selected security verdict semantics, not all registered names or value grammars.

| Source | Review result | Boundary |
|---|---|---|
| [Microsoft Learn anti-spam headers](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo) | CAT is a threat-policy category; PHSH, HPHSH/HPHISH, INTOS, BIMP, DIMP, GIMP, UIMP, SPOOF, MALW and AMP are listed. | Not an independent threat verdict. NONE is not listed in this table. Undocumented fields remain opaque. |
| [AWS SES receipt notification contents](https://docs.aws.amazon.com/ses/latest/dg/receiving-email-notifications-contents.html) | Spam and virus verdicts distinguish PASS, FAIL, GRAY and PROCESSING_FAILED. | Neither spam nor virus PASS is a negative phishing verdict. Notification documentation alone does not establish exact header names. |
| [Cisco ESA X-headers, document 118900](https://www.cisco.com/c/en/us/support/docs/security/email-security-appliance/118900-technote-esa-00.html) | Lists X-Amp-Result and examples of clean, malicious and an unscannable result (source has a spelling error). | Historical documentation; no claim of current exhaustive grammar or identical scan scope. |

No production mappings changed. The review supports the conservative polarity distinctions used by the detection design; it is not a line-by-line validation of every implementation branch. RFC review, Apache documentation, other Microsoft fields and candidate vendor names remain outstanding. No comparable explicit negative phishing verdict established by these sources.

## Standards and Apache follow-up (2026-12-19)

Public sources retrieved; selected source branches inspected. No private message data submitted.

| Source | Implementation cross-check | Residual limitation |
|---|---|---|
| [Apache SpamAssassin 4.0 manual, Tagging](https://spamassassin.apache.org/full/4.0.x/doc/spamassassin.html) | `vendors/index.ts`: status polarity, score and required fields, star count and checker version are consistent with documented default templates. | Flag NO is accepted as a compatible extension, not a documented default; templates are configurable. No fixed score threshold or scanner authenticity inferred. |
| [RFC 8058 §§3–5](https://www.rfc-editor.org/rfc/rfc8058) | DET-012 checks a reported one-click marker and recognized HTTPS syntax. | Does not validate full URI grammar, DKIM coverage, endpoint behavior or full RFC compliance. Never invoke unsubscribe. |
| [RFC 8601 §§1.2–1.6](https://www.rfc-editor.org/rfc/rfc8601) | Authentication analyzer emits reported provenance, independentlyVerified false and unknown trust. | No receiving trust boundary established; no independent authentication. |
| [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) | Retrieved message-format reference; DET-019 source inspected for singleton checks and exclusion of Received and resent fields. | Detailed cardinality and obsolete grammar review not completed; Return-Path can occur in trace blocks, so the rule is only a heuristic, not a standards violation verdict. |

No production changes. Remaining vendor candidate mappings, detailed RFC grammar and original expanded master list remain open. This review is not exhaustive certification.

## Trace cardinality correction

DET-019 now excludes Return-Path alongside Received and resent fields, consistent with the previously reviewed RFC 5322 trace-block limitation. Two regression tests cover repeated Return-Path and retained From singleton detection. Expected 435 passing regression tests plus one opt-in benchmark; local verification pending. No dependency or risk algorithm changes. Original expanded registry and exhaustive documentation review remain open.
