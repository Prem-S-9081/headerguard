import { expect, it } from "vitest";
import { SummaryOnlyReportSchema, AnalysisReportSchema, analyzeEmailInput, LIMITS } from "../src";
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
  expect(report.schemaVersion).toBe("3.10");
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

it("retains aggregate address evidence without amplification", () => {
  const addresses = Array.from({ length: 200 }, (_, i) => `user${i}@example.com`).join(", ");
  const result = analyzeEmailInput(raw(["From", "To", "Cc", "Reply-To", "Return-Path"].map(name => `${name}: ${addresses}`).join("\n")));
  if (!result.ok) throw new Error(result.error.code);
  const report = result.value;
  for (const [i, field] of (["from", "to", "cc", "replyTo", "returnPath"] as const).entries()) {
    expect(report.parsed[field]).toHaveLength(200);
    for (const address of report.parsed[field]) {
      expect(address.sourceHeaderIndex).toBe(i);
      expect(address).not.toHaveProperty("raw");
    }
  }
  expect(fitsReportBudget(report)).toBe(true);
  expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  for (const index of [1, 9999]) {
    const forged = { ...report, parsed: { ...report.parsed, from: [{ ...report.parsed.from[0]!, sourceHeaderIndex: index }] } };
    expect(AnalysisReportSchema.safeParse(forged).success).toBe(false);
  }
});

it("rejects oversized schema-valid report fields in aggregate", () => {
  const result = analyzeEmailInput(raw("From: a@example.com\nAuthentication-Results: mx.example; spf=pass"));
  if (!result.ok) throw new Error(result.error.code);
  const properties = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`x${i}`, "a".repeat(2048)]));
  const oversized = { ...result.value, authentication: Array.from({ length: 30 }, () => ({ ...result.value.authentication[0]!, properties })) };
  expect(Buffer.byteLength(JSON.stringify(oversized))).toBeGreaterThan(LIMITS.MAX_REPORT_BYTES);
  expect(AnalysisReportSchema.safeParse(oversized).success).toBe(false);
});

it("retains Unicode address evidence and meaningful findings", () => {
  const list = `"${"漢".repeat(2000)}" <a@x.io>,` + Array(199).fill("b@x.io").join(",");
  const result = analyzeEmailInput(raw(`From: a@example.com\nReply-To: b@other.example\nTo: ${list}\nCc: ${list}\n`));
  if (!result.ok) throw new Error(result.error.code);
  expect(result.value.parsed.to).toHaveLength(200);
  expect(result.value.parsed.cc).toHaveLength(200);
  expect(result.value.parsed.headers[2]?.unfoldedValue).toBe(list);
  expect(result.value.findings.map(f => f.ruleId)).toContain("DET-002");
  expect(fitsReportBudget(result.value)).toBe(true);
});

it("omits only optional observations under a constrained budget, or fails closed", async () => {
  const { fitAnalysisReport } = await import("../src/partial-report");
  const result = analyzeEmailInput(raw("From: a@example.com\nReply-To: b@other.example\n" + ("X-Mailer: " + "x".repeat(1000) + "\n").repeat(20)));
  if (!result.ok) throw new Error(result.error.code);
  const report = result.value;
  const limit = Buffer.byteLength(JSON.stringify(report)) - 1000;
  const partial = fitAnalysisReport(report, limit);
  expect(partial).not.toBeNull();
  if (!partial) throw new Error("Missing partial report");
  expect(partial.metadata).toBeUndefined();
  expect(partial.vendors).toBeUndefined();
  expect(partial.parsed).toEqual(report.parsed);
  expect(partial.findings).toEqual(report.findings);
  expect(partial.risk.contributingFindingIds).toEqual(report.risk.contributingFindingIds);
  expect(partial.limitations[0]).toMatch(/Partial report/);
  expect(partial.risk.summary).toMatch(/Partial report/);
  expect(fitsReportBudget(partial, limit)).toBe(true);
  expect(AnalysisReportSchema.safeParse(partial).success).toBe(true);
  expect(fitAnalysisReport(report, 1)).toBeNull();
});

it("matches JSON UTF-8 budget boundaries across every UTF-16 code unit", () => {
  for (let start = 0; start < 65536; start += 256) {
    const value = String.fromCharCode(...Array.from({ length: 256 }, (_, i) => start + i));
    const bytes = Buffer.byteLength(JSON.stringify(value), "utf8");
    expect(fitsReportBudget(value, bytes)).toBe(true);
    expect(fitsReportBudget(value, bytes - 1)).toBe(false);
  }
});

it("counts mixed surrogate pairs, escaped keys and large ASCII strings exactly", () => {
  const value = { "😀\n": ["a".repeat(100000), "\ud800😀\udfff", "é漢😀", -1.25e30, null] };
  const bytes = Buffer.byteLength(JSON.stringify(value), "utf8");
  expect(fitsReportBudget(value, bytes)).toBe(true);
  expect(fitsReportBudget(value, bytes - 1)).toBe(false);
});

it("returns a disclosed partial report when parsed evidence alone exceeds 2 MiB", async () => {
  const { parseEmailInput } = await import("../src");
  const text = "From: a@example.com\nReply-To: b@other.example\n" +
  Array.from({ length: 4 }, (_, i) =>
    `X-Large-${i}: ${"\ud800".repeat(60000)}`
  ).join("\n");
  const parsed = parseEmailInput(raw(text));
  if (!parsed.ok) throw new Error(parsed.error.code);
  expect(fitsReportBudget(parsed.value)).toBe(false);
  const result = analyzeEmailInput(raw(text));
  if (!result.ok) throw new Error(result.error.code);
  const report = result.value;
  expect(report.completeness.reportOutput).toBe("partial");
  expect(report.completeness.reasons).toContain("header-values-omitted");
  expect(report.omittedHeaderValueIndices).toEqual([2, 3, 4, 5]);
  expect(report.parsed.headers.map(h => h.name)).toEqual(parsed.value.headers.map(h => h.name));
  expect(report.parsed.headers.slice(0, 2)).toEqual(parsed.value.headers.slice(0, 2));
  expect(report.findings.map(f => f.ruleId)).toContain("DET-002");
  expect(fitsReportBudget(report)).toBe(true);
  expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  expect(AnalysisReportSchema.safeParse({ ...report, omittedHeaderValueIndices: [0, 2, 3, 4, 5] }).success).toBe(false);
  expect(AnalysisReportSchema.safeParse({ ...report, omittedHeaderValueIndices: [2, 2, 3, 4, 5] }).success).toBe(false);
  expect(AnalysisReportSchema.safeParse({ ...report, omittedHeaderValueIndices: undefined }).success).toBe(false);
});


it("keeps non-budget schema failures fail closed on the normal report path", () => {
  const result = analyzeEmailInput(raw("From: a@example.com"), {
    reportId: "invalid", generatedAt: "2026-01-01T00:00:00Z",
  });
  expect(result.ok).toBe(false);
  if (!result.ok) expect(result.error.code).toBe("INTERNAL_ERROR");
});

it("returns an explicitly non-replayable summary for oversized essential evidence", () => {
  const text = "From: a@example.com\nReply-To: b@other.example\nAuthentication-Results: mx.example; dmarc=fail header.from=example.com\n" +
    Array.from({ length: 4 }, () => `Received: ${"\ud800".repeat(60000)}`).join("\n");
  const result = analyzeEmailInput(raw(text));
  if (!result.ok) throw new Error(result.error.code);
  const report = result.value;
  expect(report.evidenceMode).toBe("summary-only");
  expect(report.completeness.reportOutput).toBe("partial");
  expect(report.completeness.reasons).toContain("semantic-replay-unavailable");
  expect(report.findings.map(f => f.ruleId)).toContain("DET-002");
  expect(report.routing).toEqual([]);
  expect(report.parsed.from[0]?.address).toBe("a@example.com");
  expect(report.authentication.some(a => a.mechanism === "dmarc" && a.reportedResult === "fail")).toBe(true);
  expect(fitsReportBudget(report)).toBe(true);
  expect(SummaryOnlyReportSchema.safeParse(report).success).toBe(true);
  expect(AnalysisReportSchema.safeParse(report).success).toBe(false);
  expect(SummaryOnlyReportSchema.safeParse({ ...report, evidenceMode: undefined }).success).toBe(false);
  expect(SummaryOnlyReportSchema.safeParse({ ...report, limitations: ["No omissions"] }).success).toBe(false);
  expect(SummaryOnlyReportSchema.safeParse({ ...report, risk: { ...report.risk, contributingFindingIds: [] } }).success).toBe(false);
});
