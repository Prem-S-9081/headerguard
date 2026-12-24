import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, LIMITS } from "../src";
import { fitAnalysisReport } from "../src/partial-report";
import { bytes, eml, raw } from "./helpers";

function report(input: unknown) {
  const result = analyzeEmailInput(input);
  if (!result.ok) throw new Error(result.error.code);
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  expect(Buffer.byteLength(JSON.stringify(result.value))).toBeLessThanOrEqual(LIMITS.MAX_REPORT_BYTES);
  return result.value;
}
const ids = (r: ReturnType<typeof report>) => r.findings.map(f => f.ruleId);

it("RT-001: retains indexed address evidence across distinct Unicode lists", () => {
  const list = Array.from({length: 200}, (_, i) => `"名${i}" <u${i}@example.test>`).join(", ");
  const r = report(raw(`From: a@example.test\nTo: ${list}\nCc: ${list}\nReply-To: b@other.test`));
  expect(r.parsed.to).toHaveLength(200);
  expect(r.parsed.cc).toHaveLength(200);
  expect(r.parsed.to.every(a => a.sourceHeaderIndex === 1)).toBe(true);
  expect(r.parsed.cc.every(a => a.sourceHeaderIndex === 2)).toBe(true);
  expect(ids(r)).toContain("DET-002");
});
it("RT-002: compares a foreign reply against multiple author domains", () => {
  const r = report(raw("From: a@one.test, b@two.test\nSender: a@one.test\nReply-To: c@two.test, d@three.test"));
  expect(ids(r)).toContain("DET-002");
  expect(r.findings.find(f => f.ruleId === "DET-002")?.evidence.map(e => e.headerIndex)).toEqual([0, 2]);
});
it("RT-003: handles reverse IDNA equivalence and a distinct reply", () => {
  expect(ids(report(raw("From: a@xn--bcher-kva.example\nReply-To: b@bücher.example")))).not.toContain("DET-002");
  expect(ids(report(raw("From: a@xn--bcher-kva.example\nReply-To: b@bücher.example, c@other.test")))).toContain("DET-002");
});
it("RT-004: records a value limit after diagnostics are saturated", () => {
  const r = report(raw("From: a@example.test\n" + "bad line\n".repeat(210) + "X-long: " + "a".repeat(LIMITS.MAX_HEADER_VALUE_CHARS + 1)));
  expect(r.completeness.headerAnalysis).toBe("incomplete");
  expect(r.completeness.reasons).toEqual(expect.arrayContaining(["diagnostic-limit", "header-value-limit"]));
});
it("RT-005: preserves subject bidi controls following malformed bytes", () => {
  const r = report(eml(new Uint8Array([...bytes("From: a@example.test\r\nX-z: "), 255, ...bytes("\r\nSubject: \u202eexample\r\n\r\n"), 0])));
  expect(ids(r)).toContain("DET-014");
  expect(r.completeness.reasons).toContain("encoding-uncertainty");
  expect(r.parsed.subject?.decoded).toContain("\u202e");
});
it("RT-006: distinguishes same-domain alias from foreign display identity", () => {
  const r = report(raw('From: "Team <alias@example.test>" <actual@example.test>'));
  expect(ids(r)).toContain("DET-024");
  expect(ids(r)).not.toContain("DET-008");
});
it("RT-007: retains encoding uncertainty and findings during partial output", () => {
  const r = report(eml(new Uint8Array([...bytes("From: a@example.test\nReply-To: b@other.test\nX-z: "), 255, ...bytes("\n" + ("X-Mailer: " + "x".repeat(1000) + "\n").repeat(20))])));
  const limit = Buffer.byteLength(JSON.stringify(r)) - 1000;
  const partial = fitAnalysisReport(r, limit);
  if (!partial) throw new Error("Expected partial report");
  expect(partial.completeness.headerAnalysis).toBe("incomplete");
  expect(partial.completeness.reportOutput).toBe("partial");
  expect(partial.completeness.reasons).toEqual(expect.arrayContaining(["encoding-uncertainty", "metadata-omitted", "vendor-observations-omitted"]));
  expect(partial.findings).toEqual(r.findings);
  expect(partial.parsed).toEqual(r.parsed);
  expect(AnalysisReportSchema.safeParse(partial).success).toBe(true);
});
it("RT-008: ignores body-only evidence and does not upgrade authentication trust", () => {
  const r = report(eml("From: a@example.test\r\nAuthentication-Results: mx.example.test; spf=pass smtp.mailfrom=example.test\r\n\r\nSubject: BODY_ONLY_SENTINEL\r\nReply-To: b@other.test"));
  expect(JSON.stringify(r)).not.toContain("BODY_ONLY_SENTINEL");
  expect(ids(r)).not.toContain("DET-002");
  expect(r.trustBoundary.status).toBe("unestablished");
  expect(r.authentication.length).toBeGreaterThan(0);
  expect(r.authentication.every(a => a.trust.level === "indeterminate")).toBe(true);
  expect(r.independentChecksPerformed).toEqual([]);
});
it("SR-001a: structured completeness discloses routing cap", () => {
  const r = report(raw("From: a@example.test\n" + "Received: from a.example.test by b.example.test; Mon, 1 Jan 2024 10:00:00 +0000\n".repeat(LIMITS.MAX_HOPS + 1)));
  expect(r.routing).toHaveLength(LIMITS.MAX_HOPS);
  expect(r.limitations.join(" ")).toContain("Routing truncated");
  expect(r.completeness.headerAnalysis).toBe("incomplete");
});
it("SR-001b: structured completeness discloses authentication cap", () => {
  const r = report(raw("From: a@example.test\n" + "Authentication-Results: mx.example.test; spf=pass smtp.mailfrom=example.test\n".repeat(LIMITS.MAX_AUTH_FINDINGS + 1)));
  expect(r.authentication).toHaveLength(LIMITS.MAX_AUTH_FINDINGS);
  expect(r.limitations.join(" ")).toContain("Authentication finding limit reached");
  expect(r.completeness.headerAnalysis).toBe("incomplete");
});
