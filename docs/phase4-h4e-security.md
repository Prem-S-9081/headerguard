# H4E acceptance candidate

Run the opt-in suite from the repository root:

```sh
pnpm --filter @headerguard/engine exec vitest run --config vitest.h4e.config.ts --reporter=verbose
```

29 tests: 12 batches of 1,000 seeded mutations (raw and EML), 13 batches of 512 parser stress inputs, three scaling probes, and one resource test. This is a replacement corpus, not a reproduction of the original reviewer's regex matrix. The matrix exercises the full parser with 13 header names, eight patterns, 32 lengths and two suffixes; it is not exhaustive regex coverage. Mutations may legitimately be rejected; internal errors and unsupported environments fail. Accepted reports must satisfy schema, byte budget, evidence and trust checks. Counts are logged. Fixed metadata removes random report IDs and timestamps from the harness.

Scaling: five samples per size after warmup, 8k/16k/32k/64k, each under the existing 1,500 ms budget; adjacent median ratio at most 3.5 with a 25 ms floor. These new heuristic limits are provisional, not a proof of complexity. Run on an idle machine separately from build/coverage. Vitest timeout does not reliably interrupt synchronous work; use an external process watchdog for hard termination. The earlier concurrent timing failures remain open for disposition; do not loosen thresholds to pass.

No production changes, dependencies or default test count changes. Run the normal 481-pass/1-skip suite and both audits separately. Hosted CI must still be verified on a PR or branch workflow before merge. No security closure is implied by preparing this suite.
