import { describe, expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { raw, crlf } from "./helpers";

function run(...headers: string[]) {
  const result = analyzeEmailInput(raw(crlf(headers)), {
    reportId: "hg-0123456789abcdef", generatedAt: "2026-01-01T00:00:00.000Z",
  });
  if (!result.ok) throw new Error(result.error.code);
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  return result.value;
}

describe("Phase 4 hardening", () => {
  it("reports exact domain differences without asserting misalignment", () => {
    const report = run("From: sender@example.com", "Authentication-Results: mx.example; dkim=pass header.d=mail.example.com");
    const finding = report.findings.find(f => f.ruleId === "DET-003");
    expect(finding?.severity).toBe("informational");
    expect(finding?.evidence).toHaveLength(2);
    expect(report.authentication[0]?.alignment?.dkim).toBe("not-evaluable");
  });
  it("grounds skipped malformed authentication syntax", () => {
    const report = run("From: sender@example.com", "Authentication-Results: mx.example; spf=pass (unclosed");
    expect(report.findings.find(f => f.ruleId === "DET-005")?.evidence[0]?.headerIndex).toBe(1);
    expect(report.authentication).toEqual([]);
  });
  it("reports malformed routing without alleging forgery", () => {
    const report = run("From: sender@example.com", "Received: invalid trace");
    expect(report.findings.find(f => f.ruleId === "DET-004")?.severity).toBe("informational");
  });
  it("does not fabricate evidence for absent authentication", () => {
    expect(run("From: sender@example.com").findings).toEqual([]);
  });
});

describe("Final audit regressions", () => {
  it("AUD-001 retains distinct conflicting evidence beyond the evidence cap", () => {
    const report = run(...Array.from({length: 55}, () => "From: a@example.com"), "From: b@example.com",
      ...Array.from({length: 55}, () => "X-MS-Exchange-Organization-SCL: 1"), "X-MS-Exchange-Organization-SCL: 9");
    for (const rule of ["DET-003", "DET-006"]) {
      const finding = report.findings.find(f => f.ruleId === rule);
      expect(new Set(finding?.evidence.map(e => e.rawValue)).size).toBe(2);
    }
  });
  it("AUD-002 prioritizes significant findings over informational floods", () => {
    const report = run("From: a@example.com", ...Array.from({length: 200}, () => "Authentication-Results: mx.example; dkim=pass header.d=other.example"), "X-MS-Exchange-Organization-SCL: 1", "X-MS-Exchange-Organization-SCL: 9");
    expect(report.findings.length).toBeLessThanOrEqual(200);
    expect(report.findings.some(f => f.ruleId === "DET-006")).toBe(true);
  });
  it("AUD-003 detects conflicting compound tags within and across headers", () => {
    const report = run("X-Forefront-Antispam-Report: SCL:1;SCL:9", "X-Microsoft-Antispam: BCL:1", "X-Microsoft-Antispam: BCL:8");
    expect(report.findings.filter(f => f.ruleId === "DET-006").map(f => f.evidence.length)).toEqual([1, 2]);
  });
  it("AUD-005 retains prioritized singleton entries within the entry limit", () => {
  const report = run(
    "X-Forefront-Antispam-Report: " + "XYZ:1;".repeat(1001),
    "X-MS-Exchange-Organization-SCL: 9"
  );

  expect(report.exchange.entries).toHaveLength(1000);

  expect(report.exchange.scl).not.toBeNull();

  expect(report.exchange.scl).toMatchObject({
    headerIndex: 1,
    headerName: "X-MS-Exchange-Organization-SCL",
    key: "SCL",
    rawValue: " 9",
    signalKind: "spam",
    interpretation: {
      status: "documented",
    },
  });

  expect(report.exchange.entries).toContainEqual(
    report.exchange.scl
  );
});
  it("AUD-006 preserves structured diagnostics beyond the limitation text cap", () => {
    const report = run(...Array.from({length: 60}, () => "Authentication-Results: mx.example; spf=pass (unclosed"));
    expect(report.findings.find(f => f.ruleId === "DET-005")?.evidence).toHaveLength(50);
  });
});
