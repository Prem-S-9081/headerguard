import { expect, it } from "vitest";
import { analyzeEmailInput, analyzeIdentity, assessRisk, detectFindings, LIMITS } from "../src";
import { raw } from "./helpers";

function run(text: string) {
  const result = analyzeEmailInput(raw(text));
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
}

it("aggregates repeated display observations at the identity boundary", () => {
  const r = run('From: "a@example.test" <b@other.test>, "c@example.test" <d@other.test>');
  const signals = analyzeIdentity(r.parsed).signals.filter(s => s.kind === "display-name-mismatch");
  expect(signals).toHaveLength(1);
  expect(signals[0]?.evidence).toHaveLength(1);
  expect(r.findings.filter(f => f.ruleId === "DET-008")).toHaveLength(1);
});

it("reserves distinct rule representatives even when the detection allocator overflows", () => {
  const r = run("From: a@example.test\nX-Forefront-Antispam-Report: CAT:PHSH;");
  const h = r.parsed.headers[0]!;
  const ref = { headerIndex: h.index, headerName: h.name, note: null };
  const input: Parameters<typeof detectFindings>[0] = {
    parsed: r.parsed, authentication: [], routing: [], exchange: r.exchange,
    identity: { limitations: [], signals: Array.from({ length: LIMITS.MAX_FINDINGS + 1 }, () => ({ kind: "display-name-mismatch", evidence: [ref] })) },
  };
  let limited = 0;
  const findings = detectFindings(input, () => { limited++; });
  expect(limited).toBe(1);
  expect(findings).toHaveLength(LIMITS.MAX_FINDINGS);
  expect(findings.some(f => f.ruleId === "DET-025")).toBe(true);
  expect(new Set(findings.map(f => f.id)).size).toBe(findings.length);
  expect(detectFindings(input)).toEqual(findings);
  expect(assessRisk(findings).classification).toBe("medium");
});

it("does not flag matching display mailboxes or ordinary names", () => {
  const r = run('From: "a@example.test" <a@example.test>, "Ordinary Name" <b@example.test>');
  expect(r.findings.some(f => f.ruleId === "DET-008" || f.ruleId === "DET-024")).toBe(false);
});
