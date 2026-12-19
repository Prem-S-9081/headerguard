import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { analyzeEmail, AnalysisReportSchema } from "../src";
import { raw } from "./helpers";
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
      expect(report.exchange.present).toBe(scl !== null);
      if (scl !== null) expect(report.exchange.entries.some(e => e.key === "SCL" && e.rawValue.trim() === String(scl) && e.interpretation.status === "documented")).toBe(true);
      if (i === 0 || i === 1 || i === 3) expect(report.findings.some(f => f.ruleId === "DET-002")).toBe(true);
      if (i === 4 || i === 5) {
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
