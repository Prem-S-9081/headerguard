# Sample extension disposition register

All 36 previously unlisted lexical candidates are classified below. This is a capture-policy register, not a new analyzer registry. Generic capture is conditional on valid parser input and resource limits. No vendor provenance or semantic meaning is inferred from names.

| Candidate | Current handling | Disposition |
|---|---|---|
| `authenticated-by` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `authentication-results-original` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `feedback-id` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `http` | Generic capture if syntactically accepted | Possible pasted URL/prose; exclude from semantic registry pending parser-context review |
| `x-authentication-warning` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-bigfish` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-binding` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-box-message-id` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-eopattributedmessage` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-eoptenantattributedmessage` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-fose-spam` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-kumoref` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-mailfrom` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-marketoid` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-mimeole` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-mktarchive` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-mktmaildkim` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-crosstenant-fromentityheader` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-crosstenant-network-message-id` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-crosstenant-originalarrivaltime` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-externalinoutlookresult` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-organization-avstamp-mailbox` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-organization-expirationinterval` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-organization-expirationintervalreason` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-organization-expirationstarttime` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-organization-expirationstarttimereason` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-processed-by-bccfoldering` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-exchange-transport-crosstenantheadersstamped` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-ms-publictraffictype` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-msys-api` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-notifications-client-request-id` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-notifications-email-contact-id` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-notifications-notification-event-arn` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-php-originating-script` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-pviq` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |
| `x-spamfilter-by` | Generic raw capture | Retain as opaque; documentation required before semantic promotion |

## Acceptance boundary

The 172-name explicit implementation inventory is unchanged. This register does not establish coverage of the missing original expanded master list, and no official documentation or runtime dependency audit was performed. The locally reported baseline remains 431 tests across 21 files.
