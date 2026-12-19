import { expect, it } from "vitest";
import { analyzeEmailInput, LIMITS } from "../src";
import { raw, crlf } from "./helpers";
function run(...lines: string[]) {
  const r = analyzeEmailInput(raw(crlf(["From: a@example.com", ...lines])));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
it.each([LIMITS.MAX_HOPS, LIMITS.MAX_HOPS + 1])("bounds %i hops", count => {
  const r = run(...Array.from({length: count}, () => "Received: by mx"));
  expect(r.routing).toHaveLength(LIMITS.MAX_HOPS);
  expect(r.limitations.some(s => /routing truncated/i.test(s))).toBe(count > LIMITS.MAX_HOPS);
});
it.each([LIMITS.MAX_AUTH_FINDINGS, LIMITS.MAX_AUTH_FINDINGS + 1])("bounds %i findings", count => {
  const r = run("Authentication-Results: mx; " + "spf=pass; ".repeat(count));
  expect(r.authentication).toHaveLength(LIMITS.MAX_AUTH_FINDINGS);
});
it("bounds properties", () => {
  const r = run("Authentication-Results: mx; spf=pass " + Array.from({length: 80}, (_, i) => `x.p${i}=v`).join(" "));
  expect(Object.keys(r.authentication[0]?.properties ?? {})).toHaveLength(LIMITS.MAX_AUTH_PROPERTIES);
});
it("drops oversized property", () => expect(run("Authentication-Results: mx; spf=pass reason=" + "x".repeat(LIMITS.MAX_FIELD_CHARS + 1)).authentication[0]?.properties.reason).toBeUndefined());
it("handles deeply nested comments without recursion", () => expect(run("Authentication-Results: mx; spf=pass " + "(".repeat(10000) + ")".repeat(10000)).authentication[0]?.reportedResult).toBe("pass"));
