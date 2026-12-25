import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, LIMITS, parseEmailInput } from "../src";
import { fitAnalysisReport } from "../src/partial-report";
import { assessRisk } from "../src/risk";
const raw = (text: string) => ({ kind: "raw-headers", text });
function report(text: string) {
  const r = analyzeEmailInput(raw(text));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
function parsed(text: string) {
  const r = parseEmailInput(raw(text));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
it("distinguishes exact header limit from truncation", () => {
  const text = "X-j: 1\n".repeat(LIMITS.MAX_HEADER_COUNT);
  expect(report(text).completeness.headerAnalysis).toBe("complete");
  const r = report(text + "From: a@example.com\n");
  expect(r.completeness).toMatchObject({headerAnalysis: "incomplete", reportOutput: "complete", reasons: ["header-count-limit"]});
  expect(r.limitations.join(" ")).toMatch(/truncation/);
  expect(r.risk.summary).toMatch(/^Incomplete header analysis/);
});
it("records initial and folded value truncation", () => {
  for (const text of ["X-j:" + "a".repeat(LIMITS.MAX_HEADER_VALUE_CHARS + 1), "X-j:" + "a".repeat(LIMITS.MAX_HEADER_VALUE_CHARS) + "\n b"]) {
    expect(parsed(text).limitReasons).toContain("header-value-limit");
  }
});
it("records address count and value limits", () => {
  expect(parsed("To: " + Array(201).fill("a@example.com").join(",")).limitReasons).toContain("address-list-limit");
  expect(parsed('From: "' + "a".repeat(2049) + '" <a@example.com>').limitReasons).toContain("address-value-limit");
});
it("retains truncation reason after diagnostic saturation", () => {
  const r = report("X-start: 1\n" + "bad line\n".repeat(210) + "X-j: 1\n".repeat(1001));
  expect(r.completeness.reasons).toEqual(expect.arrayContaining(["diagnostic-limit", "header-count-limit"]));
  expect(r.parsed.issues.length).toBeLessThanOrEqual(LIMITS.MAX_ISSUES);
});
it("does not change evidence-driven risk classification", () => {
  const r = report("From: a@example.com\nReply-To: b@other.example\n" + "X-j: 1\n".repeat(1000));
  expect(r.risk.classification).toBe(assessRisk(r.findings).classification);
  expect(r.risk.contributingFindingIds).toEqual(assessRisk(r.findings).contributingFindingIds);
  expect(r.findings.map(f => f.ruleId)).toContain("DET-002");
});
it("rejects contradictory completeness and missing warnings", () => {
  const r = report("X-j: 1\n".repeat(1001));
  expect(AnalysisReportSchema.safeParse({...r, completeness: {...r.completeness, headerAnalysis: "complete"}}).success).toBe(false);
  expect(AnalysisReportSchema.safeParse({...r, risk: {...r.risk, summary: "Insufficient evidence."}}).success).toBe(false);
  expect(AnalysisReportSchema.safeParse({...r, limitations: ["Other"]}).success).toBe(false);
});
it("distinguishes partial output from parser truncation", () => {
  const r = report("From: a@example.com\n" + ("X-Mailer: " + "x".repeat(1000) + "\n").repeat(20));
  const partial = fitAnalysisReport(r, Buffer.byteLength(JSON.stringify(r)) - 1000);
  expect(partial?.completeness).toEqual({headerAnalysis: "complete", reportOutput: "partial", reasons: ["metadata-omitted", "vendor-observations-omitted"]});
  expect(AnalysisReportSchema.safeParse(partial).success).toBe(true);
});
it("records truncation of derived message identifiers", () => {
  expect(parsed("Message-ID: <" + "x".repeat(2050) + "@example.com>").limitReasons).toContain("derived-value-limit");
});
