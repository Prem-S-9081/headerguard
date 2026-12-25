// Independent H8-candidate reassessment. Each test asserts the desired secure behaviour.
// R-* failures reproduce open issues; C-* are controls for earlier findings. Synthetic data only.
import { describe, expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { eml, raw } from "./helpers";

function run(input: unknown) {
  const r = analyzeEmailInput(input);
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
const ids = (r: ReturnType<typeof run>) => r.findings.map(f => f.ruleId);
const accepted = (x: unknown) => AnalysisReportSchema.safeParse(x).success;
// Pad with Received fields up to just under the 262,144-character input limit.
function padded(head: string): string {
  let left = 262_000 - head.length;
  const hops: string[] = [];
  while (left > 2_000) {
    const n = Math.min(64_000, left - 20);
    hops.push("Received: " + "漢".repeat(n));
    left -= n + 11;
  }
  return head + hops.join("\n");
}
const CLAIM = "DKIM cryptographically verified by HeaderGuard.";
const BASE = "X-Mailer: m\nFrom: a@corp.example\nReply-To: x@evil.example";

describe("R-01 sender identity survives report reduction", () => {
  it.each([["CJK", "漢".repeat(12_000)], ["ASCII", "a ".repeat(17_000)]])("%s-padded From", (_, pad) => {
    const r = run(raw(padded(`From: "${pad}" <x@evil.example>\nReply-To: y@other.example\n`)));
    expect(r.parsed.from[0]?.address).toBe("x@evil.example");
  });
});

describe("R-02 default schema rejects altered reports", () => {
  it.each<[string, (x: any) => void]>([
    ["correlation group note", x => { x.risk.correlationGroups[0].note = CLAIM; }],
    ["metadata trust basis", x => { x.metadata.observations[0].trust.basis = CLAIM; }],
    ["metadata limitations", x => { x.metadata.limitations = [CLAIM]; }],
    ["parser issue message", x => { x.parsed.issues = [{ code: "malformed-header-line", message: CLAIM, headerIndex: null }]; }],
    ["engine version", x => { x.engineVersion = "verified-by-DKIM"; }],
  ])("%s", (_, mutate) => {
    const original = run(raw(BASE));
    expect(accepted(original)).toBe(true);
    const x = structuredClone(original);
    mutate(x);
    expect(accepted(x)).toBe(false);
  });

  it("limitations of a partial report", () => {
    const x = structuredClone(run(raw(padded("From: a@corp.example\nReply-To: x@evil.example\nX-l0: " + "漢".repeat(30_000) + "\n"))));
    expect(x.completeness.reportOutput).toBe("partial");
    expect(x.evidenceMode).toBeUndefined();
    x.limitations = x.risk.limitations = ["Partial report: " + CLAIM];
    expect(accepted(x)).toBe(false);
  });

  // I2a: report-only validation cannot authenticate discarded original input.
  it.fails("erasing an incomplete-analysis disclosure", () => {
    const x: any = structuredClone(run(eml("From: a@corp.example\r\r\nReply-To: x@evil.example")));
    const clean = run(eml("From: a@corp.example"));
    Object.assign(x, { findings: clean.findings, risk: clean.risk, limitations: clean.limitations, completeness: clean.completeness });
    x.parsed.issues = [];
    x.parsed.limitReasons = [];
    expect(accepted(x)).toBe(false);
  });
});

it.each([["spaces", "  "], ["tab", "\t"]])("R-03 %s-only separator line: body fields are not analyzed silently", (_, ws) => {
  const r = run(eml(`From: a@corp.example\r\n${ws}\r\nReply-To: body@evil.example\r\n\r\nx`));
  expect(r.parsed.replyTo.length === 0 || r.completeness.headerAnalysis === "incomplete").toBe(true);
});

it.each(["<support@paypal.com> <x@evil.example>", "PayPal <support@paypal.com> x@evil.example"])(
  "R-04 ambiguous From %s is disclosed", from => {
    expect(run(raw("From: " + from)).completeness.headerAnalysis).toBe("incomplete");
  });

describe("controls for earlier findings", () => {
  it("C-001 large address lists stay bounded", () => {
    const list = Array.from({ length: 200 }, (_, i) => `"${"漢".repeat(200)}" <u${i}@a.example>`).join(", ");
    expect(Buffer.byteLength(JSON.stringify(run(raw("To: " + list + "\nFrom: a@a.example"))))).toBeLessThanOrEqual(2 * 1024 * 1024);
  });
  it("C-002 foreign Reply-To with several authors", () =>
    expect(ids(run(raw("From: a@a.example, b@b.example\nReply-To: c@c.example")))).toContain("DET-002"));
  it("C-003 Unicode and punycode domains compare equal", () =>
    expect(ids(run(raw("From: a@bücher.example\nReply-To: a@xn--bcher-kva.example")))).not.toContain("DET-002"));
  it("C-004 header cap is disclosed", () =>
    expect(run(raw(Array(1001).fill("X-a: b").join("\n"))).completeness.reasons).toContain("header-count-limit"));
  it("C-006 foreign mailbox in display name", () =>
    expect(ids(run(raw('From: "CEO a@corp.example" <x@evil.example>')))).toContain("DET-008"));
  it("SR-001 routing and authentication caps are structured", () => {
    expect(run(raw(Array(101).fill("Received: by a.example; x").join("\n"))).completeness.reasons).toContain("routing-hop-limit");
    expect(run(raw(Array(201).fill("Authentication-Results: m; spf=pass").join("\n"))).completeness.reasons).toContain("authentication-finding-limit");
  });
});
