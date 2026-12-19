# Phase 4 unified implementation inventory

Generated from the three existing coverage matrices and baseline parser/authentication/identity/routing source inspection. This is not a reconciliation against the original requested master list. All header names are normalized; overlapping analyzers are retained. Dynamic vendor namespaces and generic parser capture are not counted. Existing documentation classifications are carried forward, not independently revalidated.

Unique explicit names in this inventory: 172.

| Header | Analyzer | Support / classification |
|---|---|---|
| `arc-authentication-results` | Authentication | Reported assertions or signature properties; no cryptographic verification |
| `arc-message-signature` | Authentication | Reported assertions or signature properties; no cryptographic verification |
| `arc-seal` | Authentication | Reported assertions or signature properties; no cryptographic verification |
| `authentication-results` | Authentication | Reported assertions or signature properties; no cryptographic verification |
| `auto-submitted` | Metadata | list / Conservative syntax extraction |
| `bcc` | Parser | Singleton duplicate checks |
| `cc` | Parser | Derived message fields |
| `cc` | Parser | Singleton duplicate checks |
| `content-description` | Metadata | mime / Reported free-form text |
| `content-disposition` | Metadata | mime / Conservative syntax extraction |
| `content-id` | Metadata | mime / Conservative syntax extraction |
| `content-language` | Metadata | mime / Conservative syntax extraction |
| `content-transfer-encoding` | Metadata | mime / Conservative syntax extraction |
| `content-type` | Metadata | mime / Conservative syntax extraction |
| `date` | Parser | Derived message fields |
| `date` | Parser | Singleton duplicate checks |
| `delivered-to` | Metadata | delivery / Conservative syntax extraction |
| `disposition-notification-to` | Metadata | delivery / Conservative syntax extraction |
| `dkim-filter` | Vendor | unknown / opaque |
| `dkim-signature` | Authentication | Reported assertions or signature properties; no cryptographic verification |
| `envelope-to` | Metadata | delivery / Conservative syntax extraction |
| `final-recipient` | Metadata | delivery / Conservative syntax extraction |
| `from` | Identity | Reported mailbox and identity comparisons |
| `from` | Parser | Singleton duplicate checks |
| `in-reply-to` | Metadata | threading / Conservative syntax extraction |
| `in-reply-to` | Parser | Singleton duplicate checks |
| `ironport-data` | Vendor | ironport-compatible / opaque |
| `ironport-hdrorder` | Vendor | ironport-compatible / opaque |
| `list-archive` | Metadata | list / Conservative syntax extraction |
| `list-help` | Metadata | list / Conservative syntax extraction |
| `list-id` | Metadata | list / Conservative syntax extraction |
| `list-owner` | Metadata | list / Conservative syntax extraction |
| `list-post` | Metadata | list / Conservative syntax extraction |
| `list-subscribe` | Metadata | list / Conservative syntax extraction |
| `list-unsubscribe` | Metadata | list / Conservative syntax extraction |
| `list-unsubscribe-post` | Metadata | list / Conservative syntax extraction |
| `message-id` | Metadata | threading / Conservative syntax extraction |
| `message-id` | Parser | Derived message fields |
| `message-id` | Parser | Singleton duplicate checks |
| `mime-version` | Metadata | mime / Conservative syntax extraction |
| `original-recipient` | Metadata | delivery / Conservative syntax extraction |
| `precedence` | Metadata | list / Conservative syntax extraction |
| `received` | Metadata | delivery / Raw capture; structured interpretation in routing analyzer |
| `received` | Routing | Reported hop and timing extraction |
| `received-spf` | Authentication | Reported assertions or signature properties; no cryptographic verification |
| `references` | Metadata | threading / Conservative syntax extraction |
| `references` | Parser | Singleton duplicate checks |
| `reply-to` | Identity | Reported mailbox and identity comparisons |
| `reply-to` | Parser | Singleton duplicate checks |
| `return-path` | Metadata | delivery / Conservative syntax extraction |
| `return-path` | Identity | Reported mailbox and identity comparisons |
| `return-receipt-to` | Metadata | delivery / Conservative syntax extraction |
| `sender` | Parser | Singleton duplicate checks |
| `spfcheck` | Vendor | unknown / opaque |
| `subject` | Parser | Derived message fields |
| `subject` | Parser | Singleton duplicate checks |
| `thread-index` | Metadata | threading / Canonical base64 syntax only |
| `thread-topic` | Metadata | threading / Reported free-form text |
| `to` | Parser | Derived message fields |
| `to` | Parser | Singleton duplicate checks |
| `user-agent` | Metadata | infrastructure / Reported free-form text |
| `x-amp-file-uploaded` | Vendor | ironport-compatible / opaque |
| `x-amp-original-verdict` | Vendor | ironport-compatible / opaque |
| `x-amp-result` | Vendor | ironport-compatible / amp |
| `x-antiabuse` | Vendor | unknown / opaque |
| `x-appinfo` | Vendor | unknown / opaque |
| `x-barracuda-bayes` | Vendor | barracuda-compatible / numbers |
| `x-barracuda-connect` | Vendor | barracuda-compatible / text |
| `x-barracuda-envelope-from` | Vendor | barracuda-compatible / text |
| `x-barracuda-spam-report` | Vendor | barracuda-compatible / opaque |
| `x-barracuda-spam-score` | Vendor | barracuda-compatible / numbers |
| `x-barracuda-spam-status` | Vendor | barracuda-compatible / opaque |
| `x-barracuda-start-time` | Vendor | barracuda-compatible / text |
| `x-barracuda-url` | Vendor | barracuda-compatible / text |
| `x-client-ip` | Metadata | infrastructure / Conservative syntax extraction |
| `x-cloudmark-analysis` | Vendor | cloudmark-compatible / opaque |
| `x-cloudmark-authority` | Vendor | cloudmark-compatible / opaque |
| `x-cloudmark-score` | Vendor | cloudmark-compatible / opaque |
| `x-cmae-analysis` | Vendor | cloudmark-compatible / opaque |
| `x-cmae-score` | Vendor | cloudmark-compatible / opaque |
| `x-customspam` | Exchange | Documented / Reported interpretation |
| `x-dkim` | Vendor | unknown / opaque |
| `x-envelope-from` | Metadata | delivery / Conservative syntax extraction |
| `x-envelope-to` | Metadata | delivery / Conservative syntax extraction |
| `x-exchange-antispam` | Exchange | Candidate / Opaque |
| `x-exchange-antispam-report-cfa-test` | Exchange | Candidate / Opaque |
| `x-fireeye` | Vendor | fireeye-compatible / opaque |
| `x-forefront-antispam-report` | Exchange | Documented / Reported interpretation |
| `x-forefront-antispam-report-untrusted` | Exchange | Candidate / Opaque |
| `x-forefront-antispam-reportuntrusted` | Exchange | Candidate / Opaque |
| `x-helo` | Metadata | infrastructure / Conservative syntax extraction |
| `x-imss-dkim-white-list` | Vendor | trendmicro-compatible / opaque |
| `x-imss-scan-details` | Vendor | trendmicro-compatible / opaque |
| `x-ip-spam-verdict` | Vendor | unknown / opaque |
| `x-ironport-anti-spam-filtered` | Vendor | ironport-compatible / filtered |
| `x-ironport-anti-spam-result` | Vendor | ironport-compatible / opaque |
| `x-ironport-av` | Vendor | ironport-compatible / opaque |
| `x-ironport-mailflowpolicy` | Vendor | ironport-compatible / text |
| `x-ironport-outbreak-description` | Vendor | ironport-compatible / opaque |
| `x-ironport-outbreak-status` | Vendor | ironport-compatible / opaque |
| `x-ironport-remoteip` | Vendor | ironport-compatible / text |
| `x-ironport-reputation` | Vendor | ironport-compatible / opaque |
| `x-ironport-sendergroup` | Vendor | ironport-compatible / text |
| `x-mailer` | Metadata | infrastructure / Reported free-form text |
| `x-microsoft-antispam` | Exchange | Documented / Reported interpretation |
| `x-microsoft-antispam-mailbox-delivery` | Exchange | Candidate / Syntax only |
| `x-microsoft-antispam-message-info` | Exchange | Candidate / Opaque |
| `x-microsoft-antispam-untrusted` | Exchange | Candidate / Opaque |
| `x-mimecast-bulk-signature` | Vendor | mimecast-compatible / opaque |
| `x-mimecast-impersonation-protect` | Vendor | mimecast-compatible / opaque |
| `x-mimecast-originator` | Vendor | mimecast-compatible / text |
| `x-mimecast-spam-score` | Vendor | mimecast-compatible / numbers |
| `x-mimecast-spam-signature` | Vendor | mimecast-compatible / opaque |
| `x-mimecast-spam-status` | Vendor | mimecast-compatible / opaque |
| `x-ms-exchange-atpmessageproperties` | Exchange | Candidate / Syntax only |
| `x-ms-exchange-crosstenant-authas` | Exchange | Candidate / Opaque |
| `x-ms-exchange-crosstenant-authsource` | Exchange | Candidate / Opaque |
| `x-ms-exchange-crosstenant-id` | Exchange | Candidate / Syntax only |
| `x-ms-exchange-enablefirstcontactsafetytip` | Exchange | Previously documented / Reported interpretation |
| `x-ms-exchange-externaloriginalinternetsender` | Exchange | Previously documented / Reported interpretation |
| `x-ms-exchange-organization-authas` | Exchange | Baseline / Structured |
| `x-ms-exchange-organization-authsource` | Exchange | Baseline / Structured |
| `x-ms-exchange-organization-bulkcategory` | Exchange | Candidate / Opaque |
| `x-ms-exchange-organization-bypassfocusedinbox` | Exchange | Candidate / Syntax only |
| `x-ms-exchange-organization-messagedirectionality` | Exchange | Candidate / Opaque |
| `x-ms-exchange-organization-network-message-id` | Exchange | Baseline / Structured |
| `x-ms-exchange-organization-pcl` | Exchange | Baseline / Structured |
| `x-ms-exchange-organization-ruleid` | Exchange | Candidate / Opaque |
| `x-ms-exchange-organization-safelinksversion` | Exchange | Candidate / Opaque |
| `x-ms-exchange-organization-safetytip` | Exchange | Candidate / Opaque |
| `x-ms-exchange-organization-scl` | Exchange | Baseline / Structured |
| `x-ms-exchange-organization-spamdiagnosticmetadata` | Exchange | Candidate / Opaque |
| `x-ms-exchange-skiplistedinternetsender` | Exchange | Previously documented / Reported interpretation |
| `x-ms-exchange-transport-endtoendlatency` | Exchange | Candidate / Syntax only |
| `x-ms-office365-filtering-correlation-id` | Exchange | Candidate / Opaque |
| `x-ms-traffictypediagnostic` | Exchange | Candidate / Opaque |
| `x-original-to` | Metadata | delivery / Conservative syntax extraction |
| `x-originating-host` | Metadata | infrastructure / Conservative syntax extraction |
| `x-originating-ip` | Metadata | infrastructure / Conservative syntax extraction |
| `x-ovh-spam-reason` | Vendor | ovh-compatible / opaque |
| `x-ovh-spam-score` | Vendor | ovh-compatible / numbers |
| `x-ovh-spam-status` | Vendor | ovh-compatible / opaque |
| `x-policy` | Vendor | unknown / opaque |
| `x-proofpoint-guid` | Vendor | proofpoint-compatible / text |
| `x-proofpoint-orig-guid` | Vendor | proofpoint-compatible / text |
| `x-proofpoint-spam-details` | Vendor | proofpoint-compatible / opaque |
| `x-proofpoint-spam-reason` | Vendor | proofpoint-compatible / opaque |
| `x-proofpoint-virus-version` | Vendor | proofpoint-compatible / text |
| `x-recommended-action` | Vendor | unknown / opaque |
| `x-sbrs` | Vendor | unknown / opaque |
| `x-scanned-by` | Vendor | unknown / opaque |
| `x-sea-spam` | Vendor | unknown / opaque |
| `x-sender-ip` | Metadata | infrastructure / Conservative syntax extraction |
| `x-ses-dkim-signature` | Vendor | aws-ses-compatible / opaque |
| `x-ses-outgoing` | Vendor | aws-ses-compatible / opaque |
| `x-ses-receipt` | Vendor | aws-ses-compatible / opaque |
| `x-ses-spam-verdict` | Vendor | aws-ses-compatible / ses |
| `x-ses-virus-verdict` | Vendor | aws-ses-compatible / ses |
| `x-spam` | Vendor | unknown / opaque |
| `x-spam-checker-version` | Vendor | spamassassin-compatible / structured |
| `x-spam-flag` | Vendor | spamassassin-compatible / verdict |
| `x-spam-level` | Vendor | spamassassin-compatible / stars |
| `x-spam-report` | Vendor | spamassassin-compatible / text |
| `x-spam-score` | Vendor | unknown / number |
| `x-spam-status` | Vendor | spamassassin-compatible / structured |
| `x-spamexperts-class` | Vendor | spamexperts-compatible / opaque |
| `x-spamexperts-confidence` | Vendor | spamexperts-compatible / opaque |
| `x-spamexperts-evidence` | Vendor | spamexperts-compatible / opaque |
| `x-spamscore` | Vendor | unknown / numbers |
| `x-tm-as-matchedid` | Vendor | trendmicro-compatible / opaque |
| `x-tm-as-product-ver` | Vendor | trendmicro-compatible / text |
| `x-tm-as-result` | Vendor | trendmicro-compatible / opaque |
| `x-tm-as-result-xfilter` | Vendor | trendmicro-compatible / opaque |
| `x-tm-as-smtp` | Vendor | trendmicro-compatible / opaque |
| `x-tm-as-user-approved-sender` | Vendor | trendmicro-compatible / opaque |
| `x-tm-as-user-blocked-sender` | Vendor | trendmicro-compatible / opaque |
| `x-tm-authentication-results` | Vendor | trendmicro-compatible / opaque |
| `x-tmase-result` | Vendor | trendmicro-compatible / opaque |
| `x-tmase-snap-result` | Vendor | trendmicro-compatible / opaque |
| `x-tmase-version` | Vendor | trendmicro-compatible / text |
| `x-virus-scan` | Vendor | unknown / opaque |
| `x-virus-scanned` | Vendor | unknown / opaque |
| `x-virus-status` | Vendor | unknown / opaque |
| `x-vr-spamcause` | Vendor | ovh-compatible / opaque |
