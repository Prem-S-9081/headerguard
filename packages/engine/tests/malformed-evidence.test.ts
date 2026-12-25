import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema } from "../src";
import { raw } from "./helpers";

it.each([
  ["Authentication-Results: mx.example; dmarc=fail (unterminated", "authentication-uncertainty"],
  ["X-Forefront-Antispam-Report: CAT:PHSH;SCL:9;junk", "exchange-uncertainty"],
  ["X-Forefront-Antispam-Report: CAT:NONE;CAT:PHSH", "exchange-uncertainty"],
] as const)("discloses uninterpretable evidence: %s", (header, reason) => {
  const result = analyzeEmailInput(raw("From: a@example.test\n" + header));
  if (!result.ok) throw new Error(result.error.code);
  const report = result.value;
  expect(report.completeness.headerAnalysis).toBe("incomplete");
  expect(report.completeness.reasons).toContain(reason);
  expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  const altered = structuredClone(report);
  altered.completeness.reasons = altered.completeness.reasons.filter(r => r !== reason);
  expect(AnalysisReportSchema.safeParse(altered).success).toBe(false);
});
