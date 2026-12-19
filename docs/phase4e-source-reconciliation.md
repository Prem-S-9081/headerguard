# Phase 4E source-scope reconciliation

Owner reported 431 passing tests in 21 files for the preceding acceptance candidate. No engine changes in this checkpoint.

## V1 technical blueprint

Modules 2 and 4 explicitly name 22 distinct headers; all 22 appear in the implementation inventory. This is name coverage, not proof of complete semantics. The blueprint does not enumerate the expanded conversational master registry.

| Blueprint header | Inventory |
|---|---|
| `arc-authentication-results` | Listed |
| `arc-message-signature` | Listed |
| `arc-seal` | Listed |
| `authentication-results` | Listed |
| `cc` | Listed |
| `date` | Listed |
| `dkim-signature` | Listed |
| `from` | Listed |
| `message-id` | Listed |
| `received` | Listed |
| `received-spf` | Listed |
| `reply-to` | Listed |
| `return-path` | Listed |
| `subject` | Listed |
| `to` | Listed |
| `x-forefront-antispam-report` | Listed |
| `x-microsoft-antispam` | Listed |
| `x-ms-exchange-organization-authas` | Listed |
| `x-ms-exchange-organization-authsource` | Listed |
| `x-ms-exchange-organization-network-message-id` | Listed |
| `x-ms-exchange-organization-pcl` | Listed |
| `x-ms-exchange-organization-scl` | Listed |

## Supplied sample text reconciliation

Only unindented colon-delimited field-name candidates were counted. This lexical audit is not parser execution; malformed lines or pasted prose can produce candidates (notably `http`). No sample values or identifiers are copied into this document.

75 distinct candidates; 39 explicitly inventoried, 36 not explicitly inventoried. The latter are not claimed as structured support. Generic capture and dynamic namespace handling are separate.

| Candidate | Sample numbers | Explicit inventory |
|---|---|---|
| `authenticated-by` | 1 | Not listed |
| `authentication-results` | 2, 3, 4, 5, 6 | Listed |
| `authentication-results-original` | 2 | Not listed |
| `content-disposition` | 7 | Listed |
| `content-transfer-encoding` | 1, 7 | Listed |
| `content-type` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `date` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `dkim-signature` | 5, 6 | Listed |
| `feedback-id` | 6 | Not listed |
| `from` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `http` | 4 | Not listed |
| `list-unsubscribe` | 5 | Listed |
| `list-unsubscribe-post` | 5 | Listed |
| `message-id` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `mime-version` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `received` | 1, 2, 3, 4, 5, 6 | Listed |
| `received-spf` | 1, 2, 3, 4, 5, 6 | Listed |
| `reply-to` | 1, 2, 4, 5 | Listed |
| `return-path` | 1, 2, 5, 6 | Listed |
| `subject` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `to` | 1, 2, 3, 4, 5, 6, 7 | Listed |
| `x-authentication-warning` | 1 | Not listed |
| `x-bigfish` | 1 | Not listed |
| `x-binding` | 5 | Not listed |
| `x-box-message-id` | 1 | Not listed |
| `x-eopattributedmessage` | 2, 5, 6 | Not listed |
| `x-eoptenantattributedmessage` | 2, 5, 6 | Not listed |
| `x-forefront-antispam-report` | 1, 2, 3, 5, 6 | Listed |
| `x-fose-spam` | 1 | Not listed |
| `x-kumoref` | 5 | Not listed |
| `x-mailer` | 1, 4 | Listed |
| `x-mailfrom` | 5 | Not listed |
| `x-marketoid` | 5 | Not listed |
| `x-microsoft-antispam` | 3, 5, 6 | Listed |
| `x-microsoft-antispam-mailbox-delivery` | 3, 5, 6 | Listed |
| `x-microsoft-antispam-message-info` | 5, 6 | Listed |
| `x-mimeole` | 1 | Not listed |
| `x-mktarchive` | 5 | Not listed |
| `x-mktmaildkim` | 5 | Not listed |
| `x-ms-exchange-atpmessageproperties` | 5, 6 | Listed |
| `x-ms-exchange-crosstenant-authas` | 5, 6 | Listed |
| `x-ms-exchange-crosstenant-authsource` | 5, 6 | Listed |
| `x-ms-exchange-crosstenant-fromentityheader` | 5, 6 | Not listed |
| `x-ms-exchange-crosstenant-id` | 5, 6 | Listed |
| `x-ms-exchange-crosstenant-network-message-id` | 5, 6 | Not listed |
| `x-ms-exchange-crosstenant-originalarrivaltime` | 5, 6 | Not listed |
| `x-ms-exchange-externalinoutlookresult` | 5, 6 | Not listed |
| `x-ms-exchange-organization-authas` | 1, 5, 6 | Listed |
| `x-ms-exchange-organization-authsource` | 1, 5, 6 | Listed |
| `x-ms-exchange-organization-avstamp-mailbox` | 1 | Not listed |
| `x-ms-exchange-organization-bulkcategory` | 5 | Listed |
| `x-ms-exchange-organization-expirationinterval` | 5, 6 | Not listed |
| `x-ms-exchange-organization-expirationintervalreason` | 5, 6 | Not listed |
| `x-ms-exchange-organization-expirationstarttime` | 5, 6 | Not listed |
| `x-ms-exchange-organization-expirationstarttimereason` | 5, 6 | Not listed |
| `x-ms-exchange-organization-messagedirectionality` | 2, 5, 6 | Listed |
| `x-ms-exchange-organization-network-message-id` | 2, 5, 6 | Listed |
| `x-ms-exchange-organization-pcl` | 3 | Listed |
| `x-ms-exchange-organization-scl` | 1, 3, 5, 6 | Listed |
| `x-ms-exchange-processed-by-bccfoldering` | 5, 6 | Not listed |
| `x-ms-exchange-transport-crosstenantheadersstamped` | 5, 6 | Not listed |
| `x-ms-exchange-transport-endtoendlatency` | 5, 6 | Listed |
| `x-ms-office365-filtering-correlation-id` | 5, 6 | Listed |
| `x-ms-publictraffictype` | 5, 6 | Not listed |
| `x-ms-traffictypediagnostic` | 5, 6 | Listed |
| `x-msys-api` | 5 | Not listed |
| `x-notifications-client-request-id` | 6 | Not listed |
| `x-notifications-email-contact-id` | 6 | Not listed |
| `x-notifications-notification-event-arn` | 6 | Not listed |
| `x-php-originating-script` | 2 | Not listed |
| `x-proofpoint-spam-details` | 2 | Listed |
| `x-pviq` | 5 | Not listed |
| `x-ses-outgoing` | 6 | Listed |
| `x-spamfilter-by` | 1 | Not listed |
| `x-spamscore` | 1 | Listed |

## Remaining gates

Original expanded master list unavailable in supplied PDFs; obtain exact list before claiming reconciliation. Fresh official vendor documentation review, dependency/runtime privacy audit and final acceptance remain open. Do not infer proprietary semantics from sample names.
