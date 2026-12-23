import { expect, it } from "vitest";
import { AnalysisReportSchema, analyzeEmailInput, LIMITS } from "../src";
import { fitsReportBudget } from "../src/report-budget";
import { raw } from "./helpers";

it("counts compact JSON UTF-8 bytes including escapes and Unicode", () => {
  for (const value of [null, true, 42, "\u0000\n\\\"é😀\ud800", { a: [1, "漢字", null], b: undefined }, []]) {
    const bytes = Buffer.byteLength(JSON.stringify(value), "utf8");
    expect(fitsReportBudget(value, bytes)).toBe(true);
    expect(fitsReportBudget(value, bytes - 1)).toBe(false);
  }
});

it("normalizes repeated authentication evidence without losing raw text", () => {
  const line = "Authentication-Results: mx.example; " + "spf=pass; ".repeat(200) + "(" + "x".repeat(59_000) + ")";
  const result = analyzeEmailInput(raw("From: a@example.com\n" + line));
  if (!result.ok) throw new Error(result.error.code);
  const report = result.value;
  expect(report.schemaVersion).toBe("2.1");
  expect(report.authentication).toHaveLength(200);
  for (const f of report.authentication) {
    expect(f.evidence[0]).toEqual({ headerIndex: 1, headerName: "Authentication-Results", note: null });
    expect(f.independentlyVerified).toBe(false);
  }
  expect(report.parsed.headers[1]?.rawValue).toContain("x".repeat(59_000));
  expect(Buffer.byteLength(JSON.stringify(report))).toBeLessThan(500_000);
  expect(AnalysisReportSchema.safeParse(JSON.parse(JSON.stringify(report))).success).toBe(true);
  const f = report.authentication[0]!;
  for (const ref of [{ ...f.evidence[0]!, headerIndex: 999 }, { ...f.evidence[0]!, headerName: "From" }, { ...f.evidence[0]!, rawValue: "forged" }]) {
    expect(AnalysisReportSchema.safeParse({ ...report, authentication: [{ ...f, evidence: [ref] }] }).success).toBe(false);
  }
});

it("rejects aggregate report amplification without returning partial evidence", () => {
  const addresses = Array.from({ length: 200 }, (_, i) => `user${i}@example.com`).join(", ");
  const result = analyzeEmailInput(raw(["From", "To", "Cc", "Reply-To", "Return-Path"].map(name => `${name}: ${addresses}`).join("\n")));
  expect(result).toEqual({ ok: false, error: { code: "REPORT_TOO_LARGE", message: "The analysis report exceeds the supported size. No partial report was returned." } });
});

it("rejects oversized schema-valid report fields in aggregate", () => {
  const result = analyzeEmailInput(raw("From: a@example.com\nAuthentication-Results: mx.example; spf=pass"));
  if (!result.ok) throw new Error(result.error.code);
  const properties = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`x${i}`, "a".repeat(2048)]));
  const oversized = { ...result.value, authentication: Array.from({ length: 30 }, () => ({ ...result.value.authentication[0]!, properties })) };
  expect(Buffer.byteLength(JSON.stringify(oversized))).toBeGreaterThan(LIMITS.MAX_REPORT_BYTES);
  expect(AnalysisReportSchema.safeParse(oversized).success).toBe(false);
});
