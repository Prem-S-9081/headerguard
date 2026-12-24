import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { eml, raw } from "./helpers";

it.each(["\r\r\n", "\n\r", "\r\n\r"])("discloses ambiguous boundary %j without reading the body", eol => {
  for (const input of [raw("From: a@example.test" + eol + "Subject: BODY_SENTINEL"), eml("From: a@example.test" + eol + "Subject: BODY_SENTINEL")]) {
    const r = analyzeEmailInput(input);
    if (!r.ok) throw new Error(r.error.code);
    expect(r.value.completeness.headerAnalysis).toBe("incomplete");
    expect(r.value.completeness.reasons).toContain("header-boundary-uncertainty");
    expect(JSON.stringify(r)).not.toContain("BODY_SENTINEL");
    expect(AnalysisReportSchema.safeParse(r.value).success).toBe(true);
  }
});

it.each(["\n", "\r\n", "\r", "\uFEFF\r\n"])("rejects an empty EML header block %j", eol => {
  expect(analyzeEmailInput(eml(eol + "Subject: BODY_SENTINEL"))).toMatchObject({ ok: false, error: { code: "EMPTY_INPUT" } });
});

it.each(["\n", "\r\n"])("preserves ordinary body boundaries %j", eol => {
  const r = analyzeEmailInput(eml(["From: a@example.test", "Reply-To: b@other.test", "", "Subject: BODY_SENTINEL"].join(eol)));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.findings.some(f => f.ruleId === "DET-002")).toBe(true);
  expect(r.value.completeness.reasons).not.toContain("header-boundary-uncertainty");
  expect(JSON.stringify(r)).not.toContain("BODY_SENTINEL");
});

// A whitespace-only physical line may be folding or a body separator.
it.each([" ", "\t", " \t "])("stops at ambiguous EML separator %j", ws => {
  const r = analyzeEmailInput(eml("From: a@example.test\r\n" + ws + "\r\nReply-To: BODY_SENTINEL@other.test\r\n\r\nbody"));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.completeness.headerAnalysis).toBe("incomplete");
  expect(r.value.completeness.reasons).toContain("header-boundary-uncertainty");
  expect(r.value.parsed.replyTo).toHaveLength(0);
  expect(JSON.stringify(r)).not.toContain("BODY_SENTINEL");
  expect(AnalysisReportSchema.safeParse(r.value).success).toBe(true);
});

// Pasted headers use the same conservative privacy boundary as EML.
it.each([" ", "\t", " \t "])("stops at ambiguous pasted separator %j", ws => {
  const r = analyzeEmailInput(raw("From: a@example.test\r\n" + ws + "\r\nReply-To: BODY_SENTINEL@other.test\r\nAuthentication-Results: mx.example; spf=fail"));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.completeness.headerAnalysis).toBe("incomplete");
  expect(r.value.completeness.reasons).toContain("header-boundary-uncertainty");
  expect(r.value.parsed.replyTo).toHaveLength(0);
  expect(r.value.authentication).toHaveLength(0);
  expect(JSON.stringify(r)).not.toContain("BODY_SENTINEL");
  expect(AnalysisReportSchema.safeParse(r.value).success).toBe(true);
});

it("preserves nonempty folded pasted headers", () => {
  const r = analyzeEmailInput(raw("From: a@example.test\r\nSubject: Quarterly\r\n report\r\nReply-To: b@other.test"));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.completeness.reasons).not.toContain("header-boundary-uncertainty");
  expect(r.value.findings.some(f => f.ruleId === "DET-002")).toBe(true);
});
