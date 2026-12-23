import { expect, it } from "vitest";
import { AnalysisReportSchema, analyzeEmailInput } from "../src";
import { raw, SAMPLE_HEADERS } from "./helpers";

it("reports no established receiving trust boundary even with reported passes", () => {
  const result = analyzeEmailInput(raw(SAMPLE_HEADERS));
  if (!result.ok) throw new Error(result.error.code);
  expect(result.value.trustBoundary).toEqual({ status: "unestablished", reason: "no-trusted-receiving-context" });
  expect(result.value.independentChecksPerformed).toEqual([]);
  expect(result.value.authentication.length).toBeGreaterThan(0);
  for (const finding of result.value.authentication) {
    expect(finding.trust.level).toBe("indeterminate");
    expect(finding.independentlyVerified).toBe(false);
  }
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
});

it("rejects forged, missing or extended receiving trust boundaries", () => {
  const result = analyzeEmailInput(raw(SAMPLE_HEADERS));
  if (!result.ok) throw new Error(result.error.code);
  for (const trustBoundary of [undefined, { status: "established", reason: "no-trusted-receiving-context" }, { ...result.value.trustBoundary, trustedHeaderIndex: 0 }, { status: "unestablished", reason: "verified" }]) {
    expect(AnalysisReportSchema.safeParse({ ...result.value, trustBoundary }).success).toBe(false);
  }
});
