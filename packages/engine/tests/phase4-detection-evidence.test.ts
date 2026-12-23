import { expect, it } from "vitest";
import { analyzeAuthentication, analyzeExchange, analyzeIdentity, detectFindings, parseEmailInput } from "../src";
import { raw } from "./helpers";

it("rejects mismatched detection evidence and unrelated diagnostic references", () => {
  const parsed = parseEmailInput(raw("From: a@example.com\nAuthentication-Results: mx.example; spf=fail"));
  if (!parsed.ok) throw new Error(parsed.error.code);
  const auth = analyzeAuthentication(parsed.value);
  expect(auth.findings).toHaveLength(1);
  const input = { parsed: parsed.value, routing: [], exchange: analyzeExchange(parsed.value), identity: analyzeIdentity(parsed.value), authentication: auth.findings };
  expect(detectFindings(input).some(f => f.ruleId === "DET-001")).toBe(true);
  const invalid = auth.findings.map(f => ({ ...f, evidence: f.evidence.map(e => ({ ...e, headerName: "mismatched" })) }));
  const findings = detectFindings({ ...input, authentication: invalid, authenticationDiagnostics: [{ headerIndex: 0, kind: "malformed-or-incomplete" }, { headerIndex: 999, kind: "malformed-or-incomplete" }] });
  expect(findings.some(f => f.ruleId === "DET-001" || f.ruleId === "DET-005")).toBe(false);
});
