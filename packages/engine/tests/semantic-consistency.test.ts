import { expect, it } from "vitest";
import { AnalysisReportSchema, analyzeEmailInput } from "../src";
import { assessRisk } from "../src/risk";
import { raw } from "./helpers";

function reportFor(text: string) {
  const result = analyzeEmailInput(raw(text));
  if (!result.ok) throw new Error(result.error.code);
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  return result.value;
}

it("rejects removed findings even with recomputed risk", () => {
  const report = reportFor("From: a@example.test\nReply-To: b@other.test");
  expect(report.findings.some(f => f.ruleId === "DET-002")).toBe(true);
  const findings = report.findings.filter(f => f.ruleId !== "DET-002");
  const risk = assessRisk(findings, report.completeness.headerAnalysis === "incomplete");
  expect(AnalysisReportSchema.safeParse({ ...report, findings, risk }).success).toBe(false);
});

it("rejects altered recipient addresses with valid evidence indices", () => {
  const report = reportFor("From: a@example.test\nTo: b@example.test");
  const to = report.parsed.to.map(a => ({ ...a, address: "c@example.test", localPart: "c" }));
  expect(AnalysisReportSchema.safeParse({ ...report, parsed: { ...report.parsed, to } }).success).toBe(false);
});

it("rejects erased reproducible address limits", () => {
  const report = reportFor("From: a@example.test\nTo: " + Array.from({ length: 201 }, (_, i) => `u${i}@example.test`).join(", "));
  expect(report.parsed.limitReasons).toContain("address-list-limit");
  const parsed = { ...report.parsed, issues: [], limitReasons: [] };
  const completeness = { ...report.completeness, headerAnalysis: "complete", reasons: [] };
  const risk = assessRisk(report.findings, false);
  expect(AnalysisReportSchema.safeParse({ ...report, parsed, completeness, risk }).success).toBe(false);
});

it("rejects a plausible but invented missing-header diagnostic", () => {
  const report = reportFor("From: a@example.test");
  report.parsed.issues.push({ code: "missing-expected-header", message: 'Header "from" is not present (not necessarily an error for partial header pastes).', headerIndex: null });
  expect(AnalysisReportSchema.safeParse(report).success).toBe(false);
});

it("preserves genuine duplicate and invalid-date diagnostics", () => {
  const report = reportFor("From: a@example.test\nFrom: b@example.test\nDate: invalid");
  expect(report.parsed.issues.map(i => i.code)).toContain("duplicate-singleton-header");
  expect(report.parsed.issues.map(i => i.code)).toContain("unparseable-date");
});
