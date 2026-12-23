# H4D security candidate

HG-003: Report schema 2.1 requires an explicit unestablished receiving trust boundary. Version 2.0 reports are not accepted by the new schema; regenerate from original input. No trusted context can be supplied through headers. Existing trust and risk logic is unchanged. This does not implement authenticated external receiving context.

HG-006: CI uses full commit pins, read-only contents permission and no persisted checkout credentials. Selected v4 releases preserve the existing major versions. Release references:
- https://github.com/actions/checkout/releases/tag/v4.3.1
- https://github.com/actions/setup-node/releases/tag/v4.4.0
- https://github.com/pnpm/action-setup/releases/tag/v4.1.0

Review pinned upstream code and update pins deliberately. Pinning is not a full supply-chain audit. Hosted runner and Node patch version remain mutable. CI execution and full local runtime acceptance are pending. No production network or dependency changes.
