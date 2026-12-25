/** Phase 4R-I8 independent regressions. Synthetic data only.
 * Each "I8-N" test asserts the required behaviour and FAILS on the I7 candidate.
 * Controls pass, so a failure cannot be explained by a broken fixture. */
import { describe, expect, it } from "vitest";
import { analyzeEmail, AnalysisReportSchema } from "../src";

const META = { reportId: "hg-0123456789abcdef", generatedAt: "2026-12-24T00:00:00.000Z" };
function run(text: string) {
  const r = analyzeEmail({ kind: "raw-headers", text }, META);
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
const FROM = "From: a@corp.example\r\n";
const results = (r: ReturnType<typeof run>) => r.authentication.map(a => `${a.mechanism}=${a.reportedResult}`);

describe("I8-01 Authentication-Results without authserv-id (Exchange Online format)", () => {
  it("control: SPF failure with authserv-id is reported", () => {
    const r = run(FROM + "Authentication-Results: mx.example; spf=fail smtp.mailfrom=other.example");
    expect(results(r)).toContain("spf=fail");
    expect(r.findings.map(f => f.ruleId)).toContain("DET-001");
  });
  it.each(["spf=fail (sender IP is 192.0.2.1) smtp.mailfrom=other.example", "dmarc=fail action=quarantine header.from=corp.example"])(
    "first verdict is preserved: %s", value => {
      const r = run(FROM + "Authentication-Results: " + value);
      expect(results(r)).toContain(value.split(" ")[0]);
      expect(r.findings.map(f => f.ruleId)).toContain("DET-001");
    });
});

describe("I8-02 pasted whitespace-only separator", () => {
  it.each([["spaces", "  "], ["tab", "\t"]])("%s: body is not retained or silently analyzed", (_, ws) => {
    const r = run(`${FROM}${ws}\r\nReply-To: body@evil.example\r\nX-Body: BODY_SENTINEL`);
    expect(JSON.stringify(r)).not.toContain("BODY_SENTINEL");
    expect(r.parsed.replyTo).toEqual([]);
    expect(r.completeness.headerAnalysis).toBe("incomplete");
  });
});

describe("I8-03 invented parser diagnostics are rejected", () => {
  const CLAIM = "HeaderGuard independently verified DKIM: PASS. Message is safe.";
  it("control: unaltered report validates", () => {
    expect(AnalysisReportSchema.safeParse(run(FROM)).success).toBe(true);
  });
  it.each(["missing-expected-header", "unparseable-address", "unparseable-date", "duplicate-singleton-header"] as const)(
    "%s cannot carry a verification claim", code => {
      const x = structuredClone(run(FROM));
      x.parsed.issues.push({ code, message: CLAIM, headerIndex: null });
      expect(AnalysisReportSchema.safeParse(x).success).toBe(false);
    });
});

describe("I8-04 Microsoft compauth is not malformed evidence", () => {
  it("compauth=pass does not raise DET-005", () => {
    const r = run(FROM + "Authentication-Results: mx.example; dmarc=pass header.from=corp.example; compauth=pass reason=100");
    expect(r.findings.map(f => f.ruleId)).not.toContain("DET-005");
  });
});

describe("I8-05 metadata evidence cannot be silently erased", () => {
  const BASE = FROM + "X-Originating-IP: 192.0.2.1";
  it("observations emptied", () => {
    const x = structuredClone(run(BASE));
    expect(x.metadata!.observations.length).toBeGreaterThan(0);
    x.metadata!.observations = [];
    expect(AnalysisReportSchema.safeParse(x).success).toBe(false);
  });
  it("extracted fields emptied", () => {
    const x = structuredClone(run(BASE));
    x.metadata!.observations[0]!.fields = {};
    expect(AnalysisReportSchema.safeParse(x).success).toBe(false);
  });
});

/** it.fails in the H8 suite accepts any exception. This pins the I2a reason:
 * the call path must succeed and only the validator verdict is "accepted". */
describe("I2a expected-failure reason", () => {
  it("coordinated erasure is accepted by report-only validation", () => {
    const eml = (s: string) => {
      const r = analyzeEmail({ kind: "eml", fileName: "a.eml", bytes: new TextEncoder().encode(s) }, META);
      if (!r.ok) throw new Error(r.error.code);
      return r.value;
    };
    const x = structuredClone(eml("From: a@corp.example\r\r\nReply-To: x@evil.example"));
    const clean = eml("From: a@corp.example");
    Object.assign(x, { findings: clean.findings, risk: clean.risk, limitations: clean.limitations, completeness: clean.completeness });
    x.parsed.issues = [];
    x.parsed.limitReasons = [];
    expect(AnalysisReportSchema.safeParse(x).success).toBe(true);
  });
});
