import { describe, expect, it } from "vitest";
import { analyzeEmailInput, LIMITS } from "../src";
import { raw, crlf } from "./helpers";
function run(lines: string[]) {
  const r = analyzeEmailInput(raw(crlf(["From: a@example.com", ...lines])));
  if (!r.ok) throw new Error("Analysis failed");
  return r.value;
}
describe("authentication", () => {
  it("parses multiple assertions, comments and quoted semicolons", () => {
    const r = run(['Authentication-Results: mx; spf=pass (comment; here) smtp.mailfrom=a@example.com;', ' dkim=pass header.d=example.com reason="a;b"; vendor=weird']);
    expect(r.authentication.map(f => f.mechanism)).toEqual(["spf", "dkim", "unknown"]);
    expect(r.authentication[0]?.alignment?.spf).toBe("aligned");
    expect(r.authentication[1]?.properties.reason).toBe("a;b");
    expect(r.authentication[2]?.reportedResult).toBe("unrecognized");
    for (const f of r.authentication) {
      expect(f.independentlyVerified).toBe(false);
      expect(f.provenance).toBe("reported-in-header");
      expect(f.trust.level).toBe("indeterminate");
      expect(f.evidence[0]?.rawValue).toBe(r.parsed.headers[1]?.rawValue);
    }
  });
  it("does not turn signatures into verification", () => {
    const r = run(["Received-SPF: softfail receiver=mx; envelope-from=a@example.com", "DKIM-Signature: d=example.com; s=sel", "ARC-Seal: i=2; cv=pass; d=example.com", "ARC-Message-Signature: i=1; d=example.com", "ARC-Authentication-Results: i=2; mx; dmarc=none"]);
    expect(r.authentication.map(f => f.reportedResult)).toEqual(["softfail", "not-reported", "pass", "not-reported", "none"]);
    expect(r.authentication[1]?.identities.signingSelector).toBe("sel");
    expect(r.authentication.map(f => f.arcInstance)).toEqual([null, null, 2, 1, 2]);
  });
  it("does not guess relaxed alignment", () => {
    expect(run(["Authentication-Results: mx; spf=pass smtp.mailfrom=sub.example.com"]).authentication[0]?.alignment?.spf).toBe("not-evaluable");
  });
  it("bounds results and skips malformed syntax", () => {
    expect(run(["Authentication-Results: mx; " + "spf=pass; ".repeat(LIMITS.MAX_AUTH_FINDINGS + 1)]).authentication).toHaveLength(LIMITS.MAX_AUTH_FINDINGS);
    expect(run(["Authentication-Results: mx; spf=pass ("]).authentication).toHaveLength(0);
  });
});
