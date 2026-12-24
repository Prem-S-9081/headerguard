# Phase 4R-F3 supplementary retest

Baseline SHA-256: 5111939b1b430096b6b7035dfe2d4f931a152b00f073ea23107cf6126f84557b

This suite is supplementary, not independent certification. Run `pnpm --filter @headerguard/engine test tests/phase4r-retest.test.ts` from the repository root after copying the test into place. Preserve all output. RT-001 through RT-008 target passing behavior; SR-001a/b are deliberately ordinary failing assertions if the source-level completeness gap reproduces. Do not mark them skipped or expected-fail. No production source or existing test changes are included. Runtime results are pending. The default suite will include this file if installed. Do not stage or merge it until findings are dispositioned.

SR-001: pipeline derives structured completeness from parser limits alone; routing and authentication caps have textual warnings but no structured reason. Severity provisional medium; assess whether to extend contract or explicitly narrow its scope before final acceptance. Other analyzer limits need inventory. Tests use synthetic data only.

Owner benchmark: Node v22.21.0, mixed-1000, 10 samples, median 45.50495 ms, maximum 58.92410 ms, heap delta 27341304 bytes. Heap delta is not peak memory.
