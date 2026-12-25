import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { analyzeEmail, AnalysisReportSchema } from "../src";
import { raw, eml } from "./helpers";
const metadata = { reportId: "hg-0123456789abcdef", generatedAt: "2026-01-01T00:00:00.000Z" };
function run(text: string) {
  const result = analyzeEmail(raw(text), metadata);
  if (!result.ok) throw new Error(result.error.code);
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  expect(result.value.independentChecksPerformed).toEqual([]);
  return result.value;
}
describe("Sanitized sample-derived fixtures", () => {
  for (const [i, scl] of [7, -1, 9, null, 1, 1, null].entries()) {
    it(`sample ${i + 1}`, () => {
      const report = run(readFileSync(new URL(`./fixtures/phase4/header${i + 1}.txt`, import.meta.url), "utf8"));
      if (i === 1 || i === 2) {
        const spf = report.authentication.find(a => a.mechanism === "spf");
        expect(spf?.reportedResult).toBe(i === 1 ? "none" : "fail");
        expect(spf?.reportedBy?.authservId).toBeNull();
        expect(spf?.independentlyVerified).toBe(false);
      }
      expect(report.exchange.present).toBe(scl !== null);
      if (scl !== null) expect(report.exchange.entries.some(e => e.key === "SCL" && e.rawValue.trim() === String(scl) && e.interpretation.status === "documented")).toBe(true);
      if (i === 0 || i === 1 || i === 3) expect(report.findings.some(f => f.ruleId === "DET-002")).toBe(true);
      if (i === 4 || i === 5) {
        const composite = report.authentication.find(a => a.mechanism === "compauth");
        expect(composite?.reportedResult).toBe("pass");
        expect(composite?.properties.reason).toBe("100");
        expect(composite?.independentlyVerified).toBe(false);
        expect(report.exchange.entries.some(e => e.key === "SFV" && e.rawValue === "NSPM" && e.interpretation.status === "documented")).toBe(true);
        expect(report.exchange.entries.some(e => e.key === "CAT" && e.rawValue === "NONE" && e.interpretation.status === "documented")).toBe(true);
      }
      expect(report.risk.contributingFindingIds.every(id => report.findings.some(f => f.id === id))).toBe(true);
    });
  }
  it("detects encoded compound conflicts", () => {
    const report = run("X-Forefront-Antispam-Report: =?utf-8?Q?SCL:1=3B?=\nX-Forefront-Antispam-Report: SCL:9;\n");
    expect(report.findings.some(f => f.ruleId === "DET-006")).toBe(true);
  });
  it("does not interpret mixed encoded and literal compound syntax", () => {
    const report = run("X-Forefront-Antispam-Report: SCL:1; =?utf-8?Q?SFV:SPM?=\n");
    expect(report.exchange.entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
});

describe("Phase 4A pipeline isolation", () => {
  it("does not turn untrusted category differences into DET-006", () => {
    const report = run("From: sender@example.com\nX-Forefront-Antispam-Report: CAT:NONE;SCL:1;\nX-Forefront-Antispam-ReportUntrusted: CAT:PHSH;SCL:9;\nX-Microsoft-Antispam-Mailbox-Delivery: dest:J;\n");
    expect(report.findings.some(f => f.ruleId === "DET-006")).toBe(false);
    expect(report.exchange.trust.level).toBe("indeterminate");
    expect(report.exchange.entries.some(e => e.key === "MAILBOX:dest" && e.interpretation.status === "unknown")).toBe(true);
  });
});

describe("Phase 4A audit corrections", () => {
  it("retains core entries under proprietary entry contention", () => {
    const report = run("X-Microsoft-Antispam-Mailbox-Delivery: " + "dest:J;".repeat(1100) + "\nX-MS-Exchange-Organization-SCL: 7\nX-Forefront-Antispam-Report: CAT:SPM;\n");
    expect(report.exchange.entries.length).toBe(1000);
    expect(report.exchange.scl?.rawValue.trim()).toBe("7");
    expect(report.exchange.entries.some(e => e.key === "CAT")).toBe(true);
    expect(report.exchange.trust.level).toBe("indeterminate");
  });
  it("extracts encoded mailbox fields without interpretation", () => {
    const report = run("X-Microsoft-Antispam-Mailbox-Delivery: =?utf-8?Q?dest:J=3B?=\n");
    expect(report.exchange.entries.some(e => e.key === "MAILBOX:dest" && e.interpretation.status === "unknown")).toBe(true);
  });
  it("reports safety and IP verdict differences conservatively", () => {
    const report = run("X-Forefront-Antispam-Report: SFTY:9.19;IPV:CAL;\nX-Forefront-Antispam-Report: SFTY:9.25;IPV:NLI;\n");
    expect(report.findings.filter(f => f.ruleId === "DET-006" && f.severity === "low")).toHaveLength(2);
  });
  it("reports standalone versus compound SCL differences", () => {
    const report = run("X-Forefront-Antispam-Report: SCL:1;\nX-MS-Exchange-Organization-SCL: 7\n");
    expect(report.findings.some(f => f.ruleId === "DET-006" && f.evidence.length === 2 && f.severity === "low")).toBe(true);
  });
  it("interprets documented metadata syntax without verifying it", () => {
    const report = run("X-Forefront-Antispam-Report: CIP:192.0.2.1;CTRY:US;H:mail.example.com;LANG:en;PTR:mail.example.com;\n");
    expect(report.exchange.entries.every(e => e.interpretation.status === "documented")).toBe(true);
  });
  it("leaves malformed and duplicate metadata unknown", () => {
    const report = run("X-Forefront-Antispam-Report: CIP:999.1.1.1;CTRY:US;CTRY:GB;\n");
    expect(report.exchange.entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
});

// Exercise the same public entry point used by the future browser UI.
describe("Phase 4E integrated fixture acceptance", () => {
  it.each([1, 2, 3, 4, 5, 6, 7])("round-trips fixture %i without retaining the EML body", i => {
    const text = readFileSync(new URL(`./fixtures/phase4/header${i}.txt`, import.meta.url), "utf8");
    const header = text.trimEnd().replace(/\r?\n/g, "\r\n");
    const marker = "HG_PRIVATE_BODY_SENTINEL_4E";
    const a = run(header + "\r\n");
    const b = analyzeEmail(eml(header + "\r\n\r\n" + marker), metadata);
    if (!b.ok) throw new Error(b.error.code);
    const serialized = JSON.stringify(b.value);
    expect(serialized).not.toContain(marker);
    expect(AnalysisReportSchema.safeParse(JSON.parse(serialized)).success).toBe(true);
    expect(b.value.independentChecksPerformed).toEqual([]);
    expect(b.value.findings).toEqual(a.findings);
    expect(b.value.risk).toEqual(a.risk);
    expect(b.value.metadata).toEqual(a.metadata);
    expect(b.value.vendors).toEqual(a.vendors);
  });
});
