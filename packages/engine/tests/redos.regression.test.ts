import { describe, expect, it } from "vitest";
import { analyzeEmailInput } from "../src";

/**
 * HG-001 / HG-002: header values at the 64 KiB cap must not trigger quadratic regex work.
 * Pre-fix timings (Node 22): 3 x ARC-Seal ~8.2 s, 4 x Received ~3.2 s. Budget below is generous
 * for slow CI runners yet far under the pre-fix cost.
 */
const BASE = "From: a@example.com\nDate: Mon, 1 Jan 2024 10:00:00 +0000\nMessage-ID: <x@example.com>\n";
const BUDGET_MS = 1500;

function timed(headers: string): number {
  const t0 = performance.now();
  const r = analyzeEmailInput({ kind: "raw-headers", text: BASE + headers });
  expect(r.ok).toBe(true);
  return performance.now() - t0;
}

describe("targeted hostile header performance regressions", () => {
  it("ARC-Seal cv= followed by a long whitespace run", () => {
    expect(timed(("ARC-Seal: i=1; cv=y" + " ".repeat(64_000) + "z\n").repeat(3))).toBeLessThan(BUDGET_MS);
  });
  it("DKIM-Signature tag value followed by a long whitespace run", () => {
    expect(timed("DKIM-Signature: v=1; a=y" + " ".repeat(64_000) + "z\n")).toBeLessThan(BUDGET_MS);
  });
  it("Received with an unterminated quote full of escaped quotes", () => {
    expect(timed(("Received: \"" + "\\\"".repeat(32_000) + "\n").repeat(4))).toBeLessThan(BUDGET_MS);
  });
  it("still reports a verdict with trailing whitespace trimmed", () => {
    const r = analyzeEmailInput({ kind: "raw-headers", text: BASE + "ARC-Seal: i=1; cv=pass   \n" });
    expect(r.ok && r.value.authentication.some((a) => a.mechanism === "arc" && a.rawResult === "pass")).toBe(true);
  });
});

function report(headers: string) {
  const r = analyzeEmailInput({ kind: "raw-headers", text: BASE + headers });
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}

describe("parser security semantic compatibility", () => {
  it("preserves valid DKIM tags and unverified provenance", () => {
    const r = report("DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector; b=abc=\n");
    expect(r.authentication[0]).toMatchObject({ mechanism: "dkim", reportedResult: "not-reported", independentlyVerified: false, trust: { level: "indeterminate" }, properties: { a: "rsa-sha256", d: "example.com", s: "selector", b: "abc=" } });
  });
  it("rejects ambiguous ARC verdicts", () => {
    expect(report("ARC-Seal: i=1; cv=pass; cv=fail\n").authentication[0]).toMatchObject({ rawResult: null, reportedResult: "unrecognized" });
  });
  it("omits oversized properties", () => {
    const a = report("DKIM-Signature: v=1; a=" + "x".repeat(2049) + "; d=example.com\n").authentication[0];
    expect(a?.properties).not.toHaveProperty("a");
    expect(a?.properties.d).toBe("example.com");
  });
  it("does not broaden acceptance of embedded Unicode line separators", () => {
    const r = report("ARC-Seal: i=1; cv=pa\u2028ss\nDKIM-Signature: v=1; a=rsa\u2029sha256; d=example.com\n");
    expect(r.authentication[0]).toMatchObject({ rawResult: null, reportedResult: "unrecognized" });
    expect(r.authentication[1]?.properties).not.toHaveProperty("a");
  });
  it("suppresses malformed routing fields and preserves raw evidence", () => {
    const r = report('Received: from sender.example by mx.example with ESMTPS "unterminated; Mon, 1 Jan 2024 10:00:00 +0000\n');
    expect(r.routing).toHaveLength(1);
    const hop = r.routing[0]!;
    expect(hop).toMatchObject({ claimedFromHost: null, byHost: null, ipAddress: null, protocol: null, timestamp: null, encryption: "unknown" });
    expect(hop.issues).toContain("Malformed or incomplete Received trace.");
    expect(hop.evidence.rawValue).toBe(r.parsed.headers[hop.headerIndex]?.rawValue);
  });
  it("preserves valid routing fields and evidence", () => {
    const r = report("Received: from sender.example ([192.0.2.1]) by mx.example with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000\n");
    expect(r.routing[0]).toMatchObject({ claimedFromHost: "sender.example", byHost: "mx.example", ipAddress: "192.0.2.1", protocol: "ESMTPS", encryption: "tls-reported", timestamp: { iso: "2024-01-01T10:00:00+00:00" } });
    for (const f of r.findings) for (const e of f.evidence) expect(e.rawValue).toBe(r.parsed.headers[e.headerIndex]?.rawValue);
  });
});
