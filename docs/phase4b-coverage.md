# Phase 4B vendor coverage

The optional vendors section is emitted by the main pipeline; the standalone API remains available. Legacy reports without vendors remain accepted; older strict readers may reject new reports. All observations have indeterminate trust. Numeric vendor scores do not feed risk or detection. The Phase 4D checkpoint adds low-severity findings for selected explicit reported verdicts; see phase4cde-status.md. Names are format clues only. Unknown namespace matches are opaque and unattributed. Evidence references must match parsed headers and cannot repeat an index. Parser truncation is reported conservatively.

## Sources and interpretation limits

- Apache: https://spamassassin.apache.org/full/4.0.x/doc/spamassassin.html and https://spamassassin.apache.org/full/4.0.x/doc/Mail_SpamAssassin_Conf.html — configurable default templates; no assumed threshold. Report text is not interpreted.
- CISCO: https://www.cisco.com/c/en/us/support/docs/security/email-security-appliance/118900-technote-esa-00.html — documented header names and example values; proprietary data opaque.
- AWS: https://docs.aws.amazon.com/ses/latest/dg/receiving-email-concepts.html — actual S3 receipt header names and link to verdict definitions. https://docs.aws.amazon.com/ses/latest/dg/receiving-email-notifications-contents.html — verdict definitions.
- Candidate names have not been independently validated. Numeric and text extraction is syntactic only; no vendor semantics or thresholds inferred. All tests are synthetic; not every row has an individual test.

## Explicit registry matrix

86 unique explicit names. Dynamic prefix matches are additional.

| Header (normalized) | Format family | Extraction | Name validation | Source |
|---|---|---|---|---|
| dkim-filter | unknown | opaque | Candidate | — |
| ironport-data | ironport-compatible | opaque | Candidate | — |
| ironport-hdrorder | ironport-compatible | opaque | Candidate | — |
| spfcheck | unknown | opaque | Candidate | — |
| x-amp-file-uploaded | ironport-compatible | opaque | Documented name | CISCO |
| x-amp-original-verdict | ironport-compatible | opaque | Documented name | CISCO |
| x-amp-result | ironport-compatible | amp | Documented name | CISCO |
| x-antiabuse | unknown | opaque | Candidate | — |
| x-appinfo | unknown | opaque | Candidate | — |
| x-barracuda-bayes | barracuda-compatible | numbers | Candidate | — |
| x-barracuda-connect | barracuda-compatible | text | Candidate | — |
| x-barracuda-envelope-from | barracuda-compatible | text | Candidate | — |
| x-barracuda-spam-report | barracuda-compatible | opaque | Candidate | — |
| x-barracuda-spam-score | barracuda-compatible | numbers | Candidate | — |
| x-barracuda-spam-status | barracuda-compatible | opaque | Candidate | — |
| x-barracuda-start-time | barracuda-compatible | text | Candidate | — |
| x-barracuda-url | barracuda-compatible | text | Candidate | — |
| x-cloudmark-analysis | cloudmark-compatible | opaque | Candidate | — |
| x-cloudmark-authority | cloudmark-compatible | opaque | Candidate | — |
| x-cloudmark-score | cloudmark-compatible | opaque | Candidate | — |
| x-cmae-analysis | cloudmark-compatible | opaque | Candidate | — |
| x-cmae-score | cloudmark-compatible | opaque | Candidate | — |
| x-dkim | unknown | opaque | Candidate | — |
| x-fireeye | fireeye-compatible | opaque | Candidate | — |
| x-imss-dkim-white-list | trendmicro-compatible | opaque | Candidate | — |
| x-imss-scan-details | trendmicro-compatible | opaque | Candidate | — |
| x-ip-spam-verdict | unknown | opaque | Candidate | — |
| x-ironport-anti-spam-filtered | ironport-compatible | filtered | Documented name | CISCO |
| x-ironport-anti-spam-result | ironport-compatible | opaque | Documented name | CISCO |
| x-ironport-av | ironport-compatible | opaque | Documented name | CISCO |
| x-ironport-mailflowpolicy | ironport-compatible | text | Candidate | — |
| x-ironport-outbreak-description | ironport-compatible | opaque | Documented name | CISCO |
| x-ironport-outbreak-status | ironport-compatible | opaque | Documented name | CISCO |
| x-ironport-remoteip | ironport-compatible | text | Candidate | — |
| x-ironport-reputation | ironport-compatible | opaque | Candidate | — |
| x-ironport-sendergroup | ironport-compatible | text | Candidate | — |
| x-mimecast-bulk-signature | mimecast-compatible | opaque | Candidate | — |
| x-mimecast-impersonation-protect | mimecast-compatible | opaque | Candidate | — |
| x-mimecast-originator | mimecast-compatible | text | Candidate | — |
| x-mimecast-spam-score | mimecast-compatible | numbers | Candidate | — |
| x-mimecast-spam-signature | mimecast-compatible | opaque | Candidate | — |
| x-mimecast-spam-status | mimecast-compatible | opaque | Candidate | — |
| x-ovh-spam-reason | ovh-compatible | opaque | Candidate | — |
| x-ovh-spam-score | ovh-compatible | numbers | Candidate | — |
| x-ovh-spam-status | ovh-compatible | opaque | Candidate | — |
| x-policy | unknown | opaque | Candidate | — |
| x-proofpoint-guid | proofpoint-compatible | text | Candidate | — |
| x-proofpoint-orig-guid | proofpoint-compatible | text | Candidate | — |
| x-proofpoint-spam-details | proofpoint-compatible | opaque | Candidate | — |
| x-proofpoint-spam-reason | proofpoint-compatible | opaque | Candidate | — |
| x-proofpoint-virus-version | proofpoint-compatible | text | Candidate | — |
| x-recommended-action | unknown | opaque | Candidate | — |
| x-sbrs | unknown | opaque | Candidate | — |
| x-scanned-by | unknown | opaque | Candidate | — |
| x-sea-spam | unknown | opaque | Candidate | — |
| x-ses-dkim-signature | aws-ses-compatible | opaque | Candidate | — |
| x-ses-outgoing | aws-ses-compatible | opaque | Candidate | — |
| x-ses-receipt | aws-ses-compatible | opaque | Candidate | — |
| x-ses-spam-verdict | aws-ses-compatible | ses | Documented name | AWS |
| x-ses-virus-verdict | aws-ses-compatible | ses | Documented name | AWS |
| x-spam | unknown | opaque | Candidate | — |
| x-spam-checker-version | spamassassin-compatible | structured | Documented name | Apache |
| x-spam-flag | spamassassin-compatible | verdict | Documented name | Apache |
| x-spam-level | spamassassin-compatible | stars | Documented name | Apache |
| x-spam-report | spamassassin-compatible | text | Candidate | — |
| x-spam-score | unknown | number | Candidate | — |
| x-spam-status | spamassassin-compatible | structured | Documented name | Apache |
| x-spamexperts-class | spamexperts-compatible | opaque | Candidate | — |
| x-spamexperts-confidence | spamexperts-compatible | opaque | Candidate | — |
| x-spamexperts-evidence | spamexperts-compatible | opaque | Candidate | — |
| x-spamscore | unknown | numbers | Candidate | — |
| x-tm-as-matchedid | trendmicro-compatible | opaque | Candidate | — |
| x-tm-as-product-ver | trendmicro-compatible | text | Candidate | — |
| x-tm-as-result | trendmicro-compatible | opaque | Candidate | — |
| x-tm-as-result-xfilter | trendmicro-compatible | opaque | Candidate | — |
| x-tm-as-smtp | trendmicro-compatible | opaque | Candidate | — |
| x-tm-as-user-approved-sender | trendmicro-compatible | opaque | Candidate | — |
| x-tm-as-user-blocked-sender | trendmicro-compatible | opaque | Candidate | — |
| x-tm-authentication-results | trendmicro-compatible | opaque | Candidate | — |
| x-tmase-result | trendmicro-compatible | opaque | Candidate | — |
| x-tmase-snap-result | trendmicro-compatible | opaque | Candidate | — |
| x-tmase-version | trendmicro-compatible | text | Candidate | — |
| x-virus-scan | unknown | opaque | Candidate | — |
| x-virus-scanned | unknown | opaque | Candidate | — |
| x-virus-status | unknown | opaque | Candidate | — |
| x-vr-spamcause | ovh-compatible | opaque | Candidate | — |
