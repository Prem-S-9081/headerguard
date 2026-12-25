import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, LIMITS } from "../src";
import { raw } from "./helpers";
function report(text: string) {
  const r = analyzeEmailInput(raw(text));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
const received = "Received: by mx.example.test; Mon, 1 Jan 2024 10:00:00 +0000\n";
const auth = "Authentication-Results: mx.example.test; spf=pass\n";
it.each([0, 1])("routing exact boundary plus %i", extra => {
  const r = report(received.repeat(LIMITS.MAX_HOPS + extra));
  expect(r.completeness.reasons.includes("routing-hop-limit")).toBe(extra === 1);
  expect(r.completeness.headerAnalysis).toBe(extra ? "incomplete" : "complete");
});
it.each([0, 1])("authentication exact boundary plus %i", extra => {
  const r = report(auth.repeat(LIMITS.MAX_AUTH_FINDINGS + extra) + "Subject: unrelated\n");
  expect(r.completeness.reasons.includes("authentication-finding-limit")).toBe(extra === 1);
  expect(r.completeness.headerAnalysis).toBe(extra ? "incomplete" : "complete");
});
it("distinguishes extra authentication results within one header", () => {
  const r = report("Authentication-Results: mx; " + "spf=pass; ".repeat(LIMITS.MAX_AUTH_FINDINGS + 1));
  expect(r.completeness.reasons).toContain("authentication-finding-limit");
});
it("aggregates parser and analyzer limits and rejects removed reasons", () => {
  const r = report(received.repeat(LIMITS.MAX_HOPS + 1) + auth.repeat(LIMITS.MAX_AUTH_FINDINGS + 1) + "X-long: " + "x".repeat(LIMITS.MAX_HEADER_VALUE_CHARS + 1));
  expect(r.completeness.reasons).toEqual(expect.arrayContaining(["routing-hop-limit", "authentication-finding-limit", "header-value-limit"]));
  expect(AnalysisReportSchema.safeParse({...r, completeness: {...r.completeness, reasons: r.completeness.reasons.filter(x => x !== "routing-hop-limit")}}).success).toBe(false);
});
it("records authentication property omission", () => {
  const r = report("Authentication-Results: mx; spf=pass " + Array.from({length: LIMITS.MAX_AUTH_PROPERTIES + 1}, (_, i) => `x.p${i}=v`).join(" "));
  expect(r.completeness.reasons).toContain("authentication-property-limit");
});
