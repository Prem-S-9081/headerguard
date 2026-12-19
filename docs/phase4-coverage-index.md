# Phase 4 coverage index (implementation inventory)

This is an inventory, not a claim of full master registry compliance. Microsoft and vendor per-header matrices are in [Phase 4A](phase4a-coverage.md) and [Phase 4B](phase4b-coverage.md). Metadata names below are extracted from the current registry. All values are reported, not independently verified. Overlap with baseline analyzers is intentional.

| Metadata header | Category | Support |
|---|---|---|
| `x-originating-ip` | infrastructure | Conservative syntax extraction |
| `x-client-ip` | infrastructure | Conservative syntax extraction |
| `x-sender-ip` | infrastructure | Conservative syntax extraction |
| `x-originating-host` | infrastructure | Conservative syntax extraction |
| `x-helo` | infrastructure | Conservative syntax extraction |
| `x-mailer` | infrastructure | Reported free-form text |
| `user-agent` | infrastructure | Reported free-form text |
| `message-id` | threading | Conservative syntax extraction |
| `in-reply-to` | threading | Conservative syntax extraction |
| `references` | threading | Conservative syntax extraction |
| `thread-index` | threading | Canonical base64 syntax only |
| `thread-topic` | threading | Reported free-form text |
| `list-id` | list | Conservative syntax extraction |
| `list-help` | list | Conservative syntax extraction |
| `list-post` | list | Conservative syntax extraction |
| `list-owner` | list | Conservative syntax extraction |
| `list-archive` | list | Conservative syntax extraction |
| `list-subscribe` | list | Conservative syntax extraction |
| `list-unsubscribe` | list | Conservative syntax extraction |
| `list-unsubscribe-post` | list | Conservative syntax extraction |
| `precedence` | list | Conservative syntax extraction |
| `auto-submitted` | list | Conservative syntax extraction |
| `mime-version` | mime | Conservative syntax extraction |
| `content-type` | mime | Conservative syntax extraction |
| `content-transfer-encoding` | mime | Conservative syntax extraction |
| `content-disposition` | mime | Conservative syntax extraction |
| `content-id` | mime | Conservative syntax extraction |
| `content-description` | mime | Reported free-form text |
| `content-language` | mime | Conservative syntax extraction |
| `delivered-to` | delivery | Conservative syntax extraction |
| `envelope-to` | delivery | Conservative syntax extraction |
| `x-envelope-to` | delivery | Conservative syntax extraction |
| `x-envelope-from` | delivery | Conservative syntax extraction |
| `x-original-to` | delivery | Conservative syntax extraction |
| `original-recipient` | delivery | Conservative syntax extraction |
| `final-recipient` | delivery | Conservative syntax extraction |
| `return-receipt-to` | delivery | Conservative syntax extraction |
| `disposition-notification-to` | delivery | Conservative syntax extraction |
| `received` | delivery | Raw capture; structured interpretation in routing analyzer |
| `return-path` | delivery | Conservative syntax extraction |

Baseline authentication, identity and routing coverage still requires reconciliation against the master registry. Official documentation was not revalidated in this increment.
