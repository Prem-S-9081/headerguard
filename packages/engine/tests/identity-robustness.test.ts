import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { raw } from "./helpers";

function run(text: string) {
  const result = analyzeEmailInput(raw(text));
  if (!result.ok) throw new Error(result.error.code);
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  return result.value;
}

it("retains duplicate Reply-To evidence and discloses ambiguity", () => {
  const r = run("From: a@example.test\nReply-To: a@example.test\nReply-To: b@other.test");
  expect(r.findings.find(f => f.ruleId === "DET-002")?.evidence.map(e => e.headerIndex)).toEqual([0, 2]);
  expect(r.completeness.reasons).toContain("identity-uncertainty");
});
it("compares supported neighbors and discloses unsupported identities", () => {
  const r = run("From: a@example.test, b@bad_domain.test\nReply-To: b@other.test");
  expect(r.findings.map(f => f.ruleId)).toContain("DET-002");
  expect(r.completeness.reasons).toContain("identity-uncertainty");
});
it.each(["a@bad_domain.test", "a@example.test.", "名@example.test", '"a b"@example.test'])("discloses unsupported author %s", mailbox => {
  const r = run(`From: ${mailbox}\nReply-To: b@other.test`);
  expect(r.completeness.headerAnalysis).toBe("incomplete");
  expect(r.completeness.reasons).toContain("identity-uncertainty");
  expect(AnalysisReportSchema.safeParse({...r, completeness: {...r.completeness, reasons: r.completeness.reasons.filter(x => x !== "identity-uncertainty")}}).success).toBe(false);
});
it.each(["CEO a@example.test", "CEO (a@example.test)", "Example Support", "CEO example.test"])("does not flag matching or ordinary display %s", display => {
  const r = run(`From: "${display}" <a@example.test>`);
  expect(r.findings.some(f => f.ruleId === "DET-008" || f.ruleId === "DET-024")).toBe(false);
  expect(r.completeness.headerAnalysis).toBe("complete");
});
it("compares duplicate From fields without establishing a unique sender", () => {
  const r = run("From: a@example.test\nFrom: b@other.test\nReply-To: c@third.test");
  expect(r.findings.map(f => f.ruleId)).toContain("DET-003");
  expect(r.findings.map(f => f.ruleId)).toContain("DET-002");
  expect(r.completeness.reasons).toContain("identity-uncertainty");
});


it.each(["support＠paypal.com", "support@paypal。com", "[support@paypal.com]", "'support@paypal.com'", "support@paypal.com."])("flags compatibility or punctuated display %s", display => {
  const r = run(`From: "${display}" <x@evil.example>`);
  expect(r.findings.map(f => f.ruleId)).toContain("DET-008");
});
it("retains warnings for repeated identical From without establishing uniqueness", () => {
  const from = 'From: "billing@paypal.com" <x@evil.example>';
  const r = run(`${from}\n${from}\nReply-To: y@other.example`);
  expect(r.findings.map(f => f.ruleId)).toEqual(expect.arrayContaining(["DET-002", "DET-008"]));
  expect(r.completeness.reasons).toContain("identity-uncertainty");
});
it("does not flag matching punctuated display mailbox", () => {
  const r = run('From: "[a@example.test]" <a@example.test>');
  expect(r.findings.some(f => f.ruleId === "DET-008" || f.ruleId === "DET-024")).toBe(false);
});

it.each(["<support@paypal.com> <x@evil.example>", "PayPal <support@paypal.com> x@evil.example"])("discloses ambiguous angle syntax %s", mailbox => {
  const r = run(`From: ${mailbox}`);
  expect(r.completeness.reasons).toContain("identity-uncertainty");
});
it.each(['"Name <alias>" <a@example.test>', 'Name <a@example.test> (comment <alias>)', 'Name <a@example.test>, Other <b@example.test>'])("accepts ordinary angle syntax %s", mailbox => {
  const r = run(`From: ${mailbox}`);
  expect(r.completeness.reasons).not.toContain("identity-uncertainty");
});
