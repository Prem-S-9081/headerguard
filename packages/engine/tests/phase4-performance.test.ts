import { expect, it } from "vitest";
import { performance } from "node:perf_hooks";
import { analyzeEmailInput, LIMITS } from "../src";
import { raw, crlf } from "./helpers";

// Opt-in diagnostic: timings and heap deltas are observations, not portable budgets.
it.skipIf(process.env.HEADERGUARD_BENCHMARK !== "1")("measures bounded mixed-header analysis", () => {
  const input = raw(crlf(["From: a@example.com", ...Array.from({ length: 999 }, (_, i) =>
    i % 3 === 0 ? "Received: by mx.example.invalid" : i % 3 === 1 ?
      "Authentication-Results: mx.example.invalid; spf=pass smtp.mailfrom=example.com" :
      "X-Forefront-Antispam-Report: CAT:PHSH;SCL:9;"
  )]));
  const samples: number[] = [];
  const heapBefore = process.memoryUsage().heapUsed;
  for (let i = 0; i < 12; i++) {
    const start = performance.now();
    const result = analyzeEmailInput(input);
    const elapsed = performance.now() - start;
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.parsed.headers).toHaveLength(LIMITS.MAX_HEADER_COUNT);
    expect(result.value.findings.length).toBeLessThanOrEqual(LIMITS.MAX_FINDINGS);
    if (i >= 2) samples.push(elapsed);
  }
  samples.sort((a, b) => a - b);
  console.info(JSON.stringify({ scenario: "mixed-1000", node: process.version,
    samples: samples.length, medianMs: (samples[4]! + samples[5]!) / 2,
    maxMs: samples[9], heapDeltaBytes: process.memoryUsage().heapUsed - heapBefore }));
}, 120_000);
