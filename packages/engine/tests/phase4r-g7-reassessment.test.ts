// Independent G7 reassessment. Each test asserts the secure behavior; failures are reproductions.
// Synthetic data only. No network access.
import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { assessRisk } from "../src/risk";
import { SUMMARY_WARNING, emptyExchangeEvidence } from "../src/summary-evidence";
import { eml, raw } from "./helpers";

function run(input: unknown) {
  const r = analyzeEmailInput(input);
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
const ids = (r: ReturnType<typeof run>) => r.findings.map(f => f.ruleId);
const accepted = (x: unknown) => AnalysisReportSchema.safeParse(x).success;
const PHISH = 'From: "billing@paypal.com" <x@evil.example>';
const BASE = ["From: a@corp.example", "Reply-To: x@evil.example", "Subject: hello"];

it.each([["CRCRLF", "\r\r\n"], ["LFCR", "\n\r"]])("G7-01 %s .eml keeps headers or discloses truncation", (_, eol) => {
  const r = run(eml(BASE.join(eol)));
  expect(ids(r).includes("DET-002") || r.completeness.headerAnalysis === "incomplete").toBe(true);
});

it("G7-02 a repeated identical From does not lower the classification", () => {
  const rest = "\nReply-To: y@other.example";
  expect(run(raw(PHISH + rest)).risk.classification).toBe("medium");
  expect(run(raw(PHISH + "\n" + PHISH + rest)).risk.classification).toBe("medium");
});

it.each(["support@paypal.com.", "support@paypal.com,", "[support@paypal.com]", "'support@paypal.com'", "support@paypal.com:"])(
  "G7-03 punctuated display mailbox %s is flagged or disclosed", display => {
    const r = run(raw(`From: "${display}" <x@evil.example>`));
    expect(ids(r).includes("DET-008") || r.completeness.headerAnalysis === "incomplete").toBe(true);
  });

// Contract proposal: the default schema cannot safely accept summary-only reports.
// A separate, explicitly named schema would be needed for legitimate ones.
it("G7-04 a full report cannot be downgraded to summary-only with findings erased", () => {
  const x = structuredClone(run(raw(BASE.join("\n")))) as any;
  x.findings = []; x.risk = assessRisk([], false); x.evidenceMode = "summary-only";
  x.routing = []; x.authentication = []; x.exchange = emptyExchangeEvidence();
  delete x.metadata; delete x.vendors;
  x.omittedHeaderValueIndices = x.parsed.headers.map((h: any) => h.index);
  for (const h of x.parsed.headers) { h.rawValue = ""; h.unfoldedValue = ""; h.decodedValue = null; }
  Object.assign(x.parsed, { from: [], to: [], cc: [], replyTo: [], returnPath: [], subject: null, date: null, messageId: null, limitReasons: [], issues: [] });
  x.completeness = { headerAnalysis: "complete", reportOutput: "partial", reasons: ["metadata-omitted", "vendor-observations-omitted", "header-values-omitted", "semantic-replay-unavailable"] };
  x.risk.summary = "Partial report. " + x.risk.summary;
  x.limitations = [SUMMARY_WARNING, "Partial report: x"];
  x.risk.limitations = [SUMMARY_WARNING, "Partial report: x"];
  expect(accepted(x)).toBe(false);
});

it.each<[string, (x: any) => void]>([
  ["subject.decoded", x => { x.parsed.subject.decoded = "forged"; }],
  ["messageId", x => { x.parsed.messageId = "<forged@x.example>"; }],
  ["date", x => { x.parsed.date.iso = "2000-01-01T00:00:00+00:00"; }],
  ["decodedValue", x => { x.parsed.headers[0].decodedValue = "forged"; }],
  ["vendor verdict", x => { x.vendors.observations[0].fields.reportedVerdict = "clean"; }],
  ["verification claim", x => { x.limitations = ["DKIM cryptographically verified by HeaderGuard."]; }],
])("G7-05 rejects tampered %s", (_, mutate) => {
  const r = run(raw("X-Amp-Result: MALICIOUS\n" + BASE.join("\n") + "\nDate: Mon, 1 Jan 2024 10:00:00 +0000\nMessage-ID: <a@corp.example>"));
  const x = structuredClone(r);
  mutate(x);
  expect(accepted(x)).toBe(false);
});

it("G7-06 an unparsed Exchange segment does not silently hide a phishing category", () => {
  const r = run(raw("From: a@c.example\nX-Forefront-Antispam-Report: CAT:PHSH;SCL:9;junk"));
  expect(ids(r).includes("DET-025") || r.completeness.headerAnalysis === "incomplete").toBe(true);
});

it("G7-07 padding does not erase the sender identity from the report", () => {
  const pad = Array.from({ length: 3 }, () => "Received: " + "漢".repeat(64000)).join("\n") + "\nReceived: " + "漢".repeat(60000);
  const r = run(raw(PHISH + "\n" + pad));
  expect(r.parsed.from[0]?.address).toBe("x@evil.example");
});

it("G7-08 an .eml with an empty header block does not analyze body text", () => {
  const r = analyzeEmailInput(eml("\r\nSubject: BODY_SENTINEL\r\nFrom: body@b.example\r\n"));
  expect(JSON.stringify(r)).not.toContain("BODY_SENTINEL");
});
