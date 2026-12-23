import { describe, expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, EmailInputSchema } from "../src";
import { raw, crlf, eml } from "./helpers";

const run = (...lines: string[]) => {
  const result = analyzeEmailInput(raw(crlf(lines)), { reportId: "hg-1234567890123456", generatedAt: "2024-01-01T00:00:00Z" });
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};

describe("H4C security regressions", () => {
  it("surfaces Unicode sender domains with canonical evidence", () => {
    const report = run("From: sender@exаmple.invalid"); // Cyrillic a
    expect(report.findings.find(f => f.ruleId === "DET-029")).toMatchObject({ severity: "informational", evidence: [{ headerIndex: 0 }] });
    expect(report.risk.classification).toBe("informational");
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
  it("aggregates A-label sender and reply domains", () => {
    const report = run("From: a@xn--bcher-kva.invalid", "Reply-To: b@xn--bcher-kva.invalid");
    const findings = report.findings.filter(f => f.ruleId === "DET-029");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
  it("does not flag Unicode display names or ASCII domains", () => {
    expect(run('From: "Bücher" <a@example.invalid>', "Reply-To: b@example.invalid").findings.some(f => f.ruleId === "DET-029")).toBe(false);
  });
  it("rejects unsafe basenames at the input boundary", () => {
    for (const name of ["", ".", "..", "CON.eml", "nul.txt", "COM¹.eml", "LPT9.eml", "a:b.eml", "a/b.eml", "a\\b.eml", "a?.eml", "a.eml.", "a.eml ", " a.eml", "a\u007f.eml", "a\u202e.eml", "a\u0000.eml"]) {
      const input = eml("From: a@example.invalid\r\n\r\n", name);
      expect(EmailInputSchema.safeParse(input).success, name).toBe(false);
      const result = analyzeEmailInput(input);
      expect(result).toMatchObject({ ok: false, error: { code: "INVALID_FILE_NAME" } });
    }
  });
  it("accepts ordinary basenames and absent names", () => {
    for (const name of [null, "message.eml", "résumé.eml", "mail 1.eml", "console.eml", "COM10.eml"]) {
      expect(EmailInputSchema.safeParse(eml("From: a@example.invalid\r\n\r\n", name)).success).toBe(true);
    }
  });
  it("correlates threat categories and positive vendor scans without escalation", () => {
    const report = run("X-Forefront-Antispam-Report: CAT:PHSH;", "X-SES-Spam-Verdict: FAIL");
    expect(report.findings.find(f => f.ruleId === "DET-025")).toMatchObject({ severity: "low", confidence: "low", correlationGroup: "exchange" });
    expect(report.risk.classification).toBe("low");
    expect(report.risk.contributingFindingIds).toHaveLength(1);
    expect(report.independentChecksPerformed).toEqual([]);
  });
});
