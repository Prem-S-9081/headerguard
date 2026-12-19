import { expect, it } from "vitest";
import { analyzeEmailInput } from "../src";
import { raw, crlf } from "./helpers";
function run(...lines: string[]) {
  const r = analyzeEmailInput(raw(crlf(["From: a@example.com", ...lines])));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
it.each(["pass", "fail", "none", "softfail", "neutral", "temperror", "permerror"])("preserves SPF %s", verdict => {
  const f = run(`Authentication-Results: mx; spf=${verdict}`).authentication[0];
  expect(f?.reportedResult).toBe(verdict);
  expect(f?.independentlyVerified).toBe(false);
});
it("preserves conflicting assertions without trusting reporter", () => {
  const r = run("Authentication-Results: mx; spf=pass", "Authentication-Results: mx; spf=fail");
  expect(r.authentication.map(f => f.reportedResult)).toEqual(["pass", "fail"]);
  expect(r.authentication.every(f => f.trust.level === "indeterminate")).toBe(true);
});
it("does not invent a verdict for missing results", () => expect(run("Authentication-Results: mx; none").authentication).toEqual([]));
it("rejects ambiguous signature domain", () => expect(run("DKIM-Signature: d=example.com; d=other.example; s=x").authentication[0]?.identities.signingDomain).toBeNull());
it.each(["0", "-1", "abc", "9999999999"])("invalid ARC instance %s", i => {
  const r = run(`ARC-Seal: i=${i}; cv=pass`);
  expect(r.authentication[0]?.arcInstance).toBeNull();
  expect(r.limitations.join(" ")).toMatch(/invalid/i);
});
it("unknown vendor result", () => {
  const f = run("Authentication-Results: mx; custom=magic").authentication[0];
  expect(f?.mechanism).toBe("unknown");
  expect(f?.rawResult).toBe("magic");
  expect(f?.reportedResult).toBe("unrecognized");
});
it.each(['spf=pass (unclosed', 'spf=pass reason="unclosed'])("handles malformed syntax %s", text => expect(run(`Authentication-Results: mx; ${text}`).authentication).toEqual([]));
it("nested comments and escaped quotes", () => {
  const f = run('Authentication-Results: mx; spf=pass (outer (inner;)) reason="a\\";b"').authentication[0];
  expect(f?.reportedResult).toBe("pass");
  expect(f?.properties.reason).toBe('a\\";b');
});
it("does not infer relaxed alignment or DMARC failure", () => {
  const r = run("Authentication-Results: mx; spf=fail; dkim=pass header.d=example.com; dmarc=pass");
  expect(r.authentication[1]?.alignment?.dkim).toBe("aligned");
  expect(r.authentication[2]?.reportedResult).toBe("pass");
});
