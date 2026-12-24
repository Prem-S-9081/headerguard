import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, LIMITS } from "../src";
import { raw } from "./helpers";

function report(text: string) {
  const result = analyzeEmailInput(raw(text));
  if (!result.ok) throw new Error(result.error.code);
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  expect(Buffer.byteLength(JSON.stringify(result.value))).toBeLessThanOrEqual(LIMITS.MAX_REPORT_BYTES);
  return result.value;
}
const ids = (text: string) => report(text).findings.map(f => f.ruleId);
const author = "From: a@example.test\n";
const foreign = "Reply-To: b@other.test";

// Synthetic defensive regression fixtures; ordinary assertions, never expected-failure markers.
it("G0-001: preserves distinct security rule representation under repeated identity observations", () => {
  const list = Array.from({length: LIMITS.MAX_ADDRESSES_PER_FIELD}, (_, i) => `"<a@example.test>" <u${i}@other.test>`).join(", ");
  const r = report(`From: ${list}\nAuthentication-Results: mx.example.test; dmarc=fail header.from=other.test\nX-Forefront-Antispam-Report: CAT:PHSH;`);
  expect(r.findings.map(f => f.ruleId)).toEqual(expect.arrayContaining(["DET-001", "DET-025", "DET-008"]));
  expect(r.findings.filter(f => f.ruleId === "DET-008")).toHaveLength(1);
});
it("G0-004: bounded report for large retained header evidence", () => {
  const r = report(author + Array.from({length: 4}, (_, i) => `X-large-${i}: ${"漢".repeat(60000)}`).join("\n"));
  expect(r.parsed.from[0]?.address).toBe("a@example.test");
});
it("G0-005: duplicate Reply-To fields do not suppress foreign domain comparison", () => {
  expect(ids(author + "Reply-To: a@example.test\n" + foreign)).toContain("DET-002");
});
it("G0-006: unsupported neighboring author does not suppress valid comparison", () => {
  expect(ids("From: a@example.test, b@bad_domain.test\n" + foreign)).toContain("DET-002");
});
it.each(["a@bad_domain.test", "a@example.test.", "名@example.test", '"a b"@example.test'])("G0-007–010: compare or disclose uncertainty for %s", mailbox => {
  const r = report(`From: ${mailbox}\n${foreign}`);
  expect(r.findings.some(f => f.ruleId === "DET-002") || r.completeness.headerAnalysis === "incomplete").toBe(true);
});
it.each(["CEO a@example.test", "CEO (a@example.test)"])("G0-011–012: embedded mailbox in %s", display => {
  expect(ids(`From: "${display}" <b@other.test>`)).toContain("DET-008");
});
it("G0-013: bare CR must preserve separate headers or disclose incomplete analysis", () => {
  const r = report("From: a@example.test\rReply-To: b@other.test");
  expect(r.findings.some(f => f.ruleId === "DET-002") || r.completeness.headerAnalysis === "incomplete").toBe(true);
});
