import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { eml, raw } from "./helpers";

it.each(["\r", "\n", "\r\n"])("preserves headers, folds and body boundary for %j", eol => {
  const text = ["From: a@example.test", "Reply-To: b@other.test", "Subject: first", " second", "", "X-Private: BODY_SECRET"].join(eol);
  for (const input of [raw(text), eml(text)]) {
    const result = analyzeEmailInput(input);
    if (!result.ok) throw new Error(result.error.code);
    const report = result.value;
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
    expect(report.findings.some(f => f.ruleId === "DET-002")).toBe(true);
    expect(report.parsed.headers.map(h => h.normalizedName)).toEqual(["from", "reply-to", "subject"]);
    expect(report.parsed.headers[2]?.rawValue).toBe(` first${eol} second`);
    expect(report.parsed.subject?.raw).toBe("first second");
    expect(JSON.stringify(report)).not.toContain("BODY_SECRET");
    expect(report.parsed.issues.some(i => i.message.includes("bare CR"))).toBe(eol === "\r");
  }
});

it("preserves mixed line endings without merging fields", () => {
  const result = analyzeEmailInput(raw("From: a@example.test\rReply-To: b@other.test\r\nSubject: first\n second\r\rX-Private: BODY_SECRET"));
  if (!result.ok) throw new Error(result.error.code);
  expect(result.value.findings.some(f => f.ruleId === "DET-002")).toBe(true);
  expect(result.value.parsed.headers).toHaveLength(3);
  expect(JSON.stringify(result.value)).not.toContain("BODY_SECRET");
});
