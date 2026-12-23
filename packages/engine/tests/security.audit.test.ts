import { expect, it } from "vitest";
import { analyzeEmailInput, LIMITS } from "../src";
import { raw, crlf } from "./helpers";
function run(...lines: string[]) {
  const r = analyzeEmailInput(raw(crlf(["From: a@example.com", ...lines])));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
it.each(["dkim=softfail", "dmarc=neutral", "vendor=pass"])("rejects unsupported verdict %s", v => {
  expect(run(`Authentication-Results: mx; ${v}`).authentication[0]?.reportedResult).toBe("unrecognized");
});
it("does not extract quoted routing clauses", () => {
  const h = run('Received: from a by b id "with ESMTPS"; 1 Jan 2024 10:00:00 +0000').routing[0];
  expect(h?.encryption).toBe("unknown");
  expect(h?.byHost).toBe("b");
});
it("suppresses potentially truncated evidence", () => {
  const r = run("Authentication-Results: mx; spf=pass " + "x".repeat(LIMITS.MAX_HEADER_VALUE_CHARS), "Received: from a by b with ESMTPS " + "x".repeat(LIMITS.MAX_HEADER_VALUE_CHARS));
  expect(r.authentication).toHaveLength(0);
  expect(r.routing[0]?.protocol).toBeNull();
  expect(r.routing[0]?.issues.join(" ")).toMatch(/truncated/);
});
it("does not align malformed identities", () => {
  expect(run("Authentication-Results: mx; spf=pass smtp.mailfrom=a@b@example.com").authentication[0]?.alignment?.spf).toBe("not-evaluable");
});
it("reports omitted properties", () => {
  expect(run("DKIM-Signature: d=a.example; d=b.example").limitations.join(" ")).toMatch(/ambiguous/);
});
it.each([50, 51])("bounds ARC instance %i", i => {
  expect(run(`ARC-Seal: i=${i}; cv=pass`).authentication[0]?.arcInstance).toBe(i === 50 ? 50 : null);
});
it("distinguishes oversized verdict from absent verdict", () => {
  expect(run("Authentication-Results: mx; spf=" + "x".repeat(LIMITS.MAX_FIELD_CHARS + 1)).authentication[0]?.reportedResult).toBe("unrecognized");
});
it("bounds combined diagnostics", () => {
  const r = run(...Array.from({length: 100}, () => "Authentication-Results: mx; invalid"), ...Array.from({length: 101}, () => "Received: by mx"));
  expect(r.limitations.length).toBeLessThanOrEqual(LIMITS.MAX_LIMITATIONS);
});
it("reports missing evidence", () => expect(run().limitations.join(" ")).toMatch(/insufficient evidence/));

it.each([
  ["cv=pass", "pass"], ["cv=fail", "fail"], ["cv=none", "none"],
  ["", "not-reported"], ["cv=", "unrecognized"], ["cv", "unrecognized"],
  ["cv=pass; CV=fail", "unrecognized"], ["cv=pass; cv=pass", "unrecognized"],
  ["cv=\"pass\"", "unrecognized"], ["cv=unknown", "unrecognized"],
  ["cv=" + "x".repeat(LIMITS.MAX_FIELD_CHARS + 1), "unrecognized"],
] as const)("classifies ARC-Seal verdict %s", (tag, expected) => {
  const report = run(`ARC-Seal: i=1; ${tag}`);
  const f = report.authentication[0];
  expect(f?.reportedResult).toBe(expected);
  expect(f?.independentlyVerified).toBe(false);
  expect(report.parsed.headers[f?.evidence[0]?.headerIndex ?? -1]?.rawValue).toContain(tag);
});
it("classifies ARC verdict beyond the property cap", () => {
  const tags = Array.from({length: LIMITS.MAX_AUTH_PROPERTIES}, (_, i) => `x${i}=a`).join("; ");
  const r = run(`ARC-Seal: i=1; ${tags}; cv=pass`);
  expect(r.authentication[0]?.reportedResult).toBe("pass");
  expect(r.limitations.join(" ")).toMatch(/ambiguous or omitted/);
});
it("does not mistake commented or quoted cv for a verdict", () => {
  expect(run('ARC-Seal: i=1; x="cv=pass"; (cv=fail)').authentication[0]?.reportedResult).toBe("not-reported");
});

it("analyzes hostile URL declarations without invoking common network APIs", () => {
  const names = ["fetch", "XMLHttpRequest", "WebSocket", "EventSource"] as const;
  const originals = names.map(name => Object.getOwnPropertyDescriptor(globalThis, name));
  const calls: string[] = [];
  try {
    for (const name of names) {
      Object.defineProperty(globalThis, name, { configurable: true, writable: true, value: function () {
        calls.push(name);
        throw new Error("Unexpected network access");
      } });
    }
    const report = run("List-Unsubscribe: <https://example.invalid/private>",
      "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
      "Content-Type: text/html", "Received: from example.invalid by mx.example.invalid");
    expect(report.independentChecksPerformed).toEqual([]);
    expect(calls).toEqual([]);
  } finally {
    names.forEach((name, i) => {
      const original = originals[i];
      if (original) Object.defineProperty(globalThis, name, original);
      else Reflect.deleteProperty(globalThis, name);
    });
  }
});

it("bounds integrated output under mixed header contention", () => {
  const report = run(...Array.from({ length: 900 }, (_, i) => {
    switch (i % 3) {
      case 0: return "Received: by mx.example.invalid";
      case 1: return "Authentication-Results: mx.example.invalid; spf=pass smtp.mailfrom=example.com";
      default: return "X-Forefront-Antispam-Report: CAT:PHSH;SCL:9;";
    }
  }));
  expect(report.parsed.headers).toHaveLength(901);
  expect(report.routing.length).toBeLessThanOrEqual(LIMITS.MAX_HOPS);
  expect(report.authentication.length).toBeLessThanOrEqual(LIMITS.MAX_AUTH_FINDINGS);
  expect(report.findings.length).toBeLessThanOrEqual(LIMITS.MAX_FINDINGS);
  expect(report.limitations.length).toBeLessThanOrEqual(LIMITS.MAX_LIMITATIONS);
  expect(report.findings.every(f => f.evidence.length <= LIMITS.MAX_EVIDENCE_PER_FINDING)).toBe(true);
});
