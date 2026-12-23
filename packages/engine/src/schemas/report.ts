import { fitsReportBudget } from "../report-budget";
import { lowerAscii, trimWsp, unfold } from "../parser/text";
import { assessRisk } from "../risk/assessor";
import { metadataCategory, metadataOpaque } from "../metadata";
import { metadataFields } from "../metadata/structured";
import { MetadataAnalysisSchema } from "./metadata";
import { VendorAnalysisSchema } from "./vendor";
import { z } from "zod";
import { LIMITS } from "../limits";
import { untrustedText } from "./common";
import { AuthenticationFindingSchema } from "./authentication";
import { ExchangeAnalysisSchema } from "./exchange";
import { ParsedEmailSchema } from "./parsed-email";
import { RiskAssessmentSchema } from "./risk";
import { RoutingHopSchema } from "./routing";
import { SecurityFindingSchema } from "./finding";

/** Legacy reports may omit extraction; supplied nonempty fields must match evidence. */
function validMetadataFields(actual: Record<string, string> | undefined, expected: Record<string, string>): boolean {
  if (actual === undefined || Object.keys(actual).length === 0) return true;
  const keys = Object.keys(actual);
  // Older MIME reports may omit newly introduced optional parameter observations.
  const optionalMimeKeys = new Set(["reportedCharset", "reportedBoundaryPresent", "reportedFilenamePresent"]);
  return keys.every(key => Object.prototype.hasOwnProperty.call(expected, key) && actual[key] === expected[key]) &&
    Object.keys(expected).every(key => Object.prototype.hasOwnProperty.call(actual, key) || optionalMimeKeys.has(key));
}

export const AnalysisReportSchema = z
  .object({
    schemaVersion: z.literal("2.1"),
    trustBoundary: z.object({ status: z.literal("unestablished"), reason: z.literal("no-trusted-receiving-context") }).strict(),
    reportId: z.string().regex(/^hg-[a-z0-9]{16,32}$/),
    engineVersion: untrustedText(32),
    generatedAt: z.string().datetime({ offset: true }),
    input: z.object({ kind: z.enum(["raw-headers", "eml"]), sizeBytes: z.number().int().nonnegative() }).strict(),
    parsed: ParsedEmailSchema,
    authentication: z.array(AuthenticationFindingSchema).max(LIMITS.MAX_AUTH_FINDINGS),
    exchange: ExchangeAnalysisSchema,
    vendors: VendorAnalysisSchema.optional(),
    metadata: MetadataAnalysisSchema.optional(),
    routing: z.array(RoutingHopSchema).max(LIMITS.MAX_HOPS),
    findings: z.array(SecurityFindingSchema).max(LIMITS.MAX_FINDINGS),
    risk: RiskAssessmentSchema,
    independentChecksPerformed: z.tuple([]),
    limitations: z.array(untrustedText(1_000)).min(1).max(LIMITS.MAX_LIMITATIONS),
  })
  .strict()
  .superRefine((report, ctx) => {
    if (!fitsReportBudget(report)) {
      ctx.addIssue({ code: "custom", message: "Report exceeds serialized byte budget." });
      return;
    }
    const headers = new Map(report.parsed.headers.map(h => [h.index, h]));
    const expectedIndex = new Map<string, number[]>();
    report.parsed.headers.forEach((h, i) => {
      if (h.index !== i || h.normalizedName !== lowerAscii(h.name) || h.unfoldedValue !== trimWsp(unfold(h.rawValue))) {
        ctx.addIssue({ code: "custom", path: ["parsed", "headers", i], message: "Inconsistent header position or normalization." });
      }
      const indices = expectedIndex.get(h.normalizedName) ?? [];
      indices.push(i);
      expectedIndex.set(h.normalizedName, indices);
    });
    // Zod record parsing may omit __proto__; never use that key for lookup.
    const actualIndex = Object.entries(report.parsed.headerIndexByName).filter(([name]) => name !== "__proto__");
    expectedIndex.delete("__proto__");
    if (actualIndex.length !== expectedIndex.size || actualIndex.some(([name, indices]) => {
      const expected = expectedIndex.get(name);
      return !expected || indices.length !== expected.length || indices.some((index, i) => index !== expected[i]);
    })) {
      ctx.addIssue({ code: "custom", path: ["parsed", "headerIndexByName"], message: "Header lookup does not match parsed evidence." });
    }
    // Offline reports cannot establish a trusted receiving boundary.
    const matchesEvidence = (ref: { headerIndex: number; headerName: string }): boolean => {
      const h = headers.get(ref.headerIndex);
      return !!h && h.name === ref.headerName;
    };
    report.authentication.forEach((finding, i) => {
      const reporter = finding.reportedBy;
      if (finding.trust.level !== "indeterminate" || finding.evidence.some(ref => !matchesEvidence(ref)) ||
          (reporter !== null && (!finding.evidence.some(ref => ref.headerIndex === reporter.headerIndex) ||
            headers.get(reporter.headerIndex)?.normalizedName !== reporter.sourceHeader))) {
        ctx.addIssue({ code: "custom", path: ["authentication", i], message: "Invalid authentication evidence or trust." });
      }
    });
    const routingSeen = new Set<number>();
    report.routing.forEach((hop, i) => {
      if (hop.trust.level !== "indeterminate" || hop.hopIndex !== i || routingSeen.has(hop.headerIndex) ||
          hop.headerIndex !== hop.evidence.headerIndex || hop.rawValue !== headers.get(hop.headerIndex)?.rawValue ||
          !matchesEvidence(hop.evidence) || headers.get(hop.headerIndex)?.normalizedName !== "received") {
        ctx.addIssue({ code: "custom", path: ["routing", i], message: "Invalid routing evidence or trust." });
      }
      routingSeen.add(hop.headerIndex);
    });
    if (report.exchange.trust.level !== "indeterminate") {
      ctx.addIssue({ code: "custom", path: ["exchange", "trust"], message: "Unsupported Exchange trust upgrade." });
    }
    report.findings.forEach((finding, i) => {
      const seen = new Set<number>();
      finding.evidence.forEach((ref, j) => {
        const h = headers.get(ref.headerIndex);
        if (!h || h.name !== ref.headerName || seen.has(ref.headerIndex)) {
          ctx.addIssue({ code: "custom", path: ["findings", i, "evidence", j], message: "Invalid or repeated finding evidence." });
        }
        seen.add(ref.headerIndex);
      });
    });
    const findingIds = new Set(report.findings.map(f => f.id));
    if (findingIds.size !== report.findings.length) {
      ctx.addIssue({ code: "custom", path: ["findings"], message: "Repeated finding identifier." });
    }
    const expectedRisk = assessRisk(report.findings);
    const sameIds = (actual: string[], expected: string[]): boolean =>
      actual.length === expected.length && new Set(actual).size === actual.length && expected.every(id => actual.includes(id));
    if (report.risk.classification !== expectedRisk.classification || report.risk.confidence !== expectedRisk.confidence || !sameIds(report.risk.contributingFindingIds, expectedRisk.contributingFindingIds)) {
      ctx.addIssue({ code: "custom", path: ["risk"], message: "Risk classification or contributors do not match findings." });
    }
    const expectedGroups = new Map(expectedRisk.correlationGroups.map(g => [g.groupId, g.findingIds]));
    const groupIds = new Set(report.risk.correlationGroups.map(g => g.groupId));
    if (groupIds.size !== report.risk.correlationGroups.length || groupIds.size !== expectedGroups.size || report.risk.correlationGroups.some(g => {
      const expected = expectedGroups.get(g.groupId);
      return !expected || !sameIds(g.findingIds, expected);
    })) {
      ctx.addIssue({ code: "custom", path: ["risk", "correlationGroups"], message: "Risk correlation groups do not match findings." });
    }
    const metadataSeen = new Set<number>();
    report.metadata?.observations.forEach((o, i) => {
      const h = headers.get(o.evidence.headerIndex);
      if (!h || h.name !== o.evidence.headerName || metadataSeen.has(o.evidence.headerIndex) || metadataCategory(h.normalizedName) !== o.category || (o.status === "reported" && metadataOpaque(report.parsed, h)) || !validMetadataFields(o.fields, o.status === "reported" ? metadataFields(h.normalizedName, h.unfoldedValue.trim()) : {}) || (o.status === "reported" && o.value !== h.unfoldedValue.trim())) {
        ctx.addIssue({ code: "custom", path: ["metadata", "observations", i], message: "Invalid or repeated metadata evidence." });
      }
      metadataSeen.add(o.evidence.headerIndex);
    });
    const seen = new Set<number>();
    report.vendors?.observations.forEach((o, i) => {
      const h = headers.get(o.evidence.headerIndex);
      if (!h || h.name !== o.evidence.headerName || seen.has(o.evidence.headerIndex)) {
        ctx.addIssue({ code: "custom", path: ["vendors", "observations", i, "evidence"], message: "Invalid or repeated vendor evidence reference." });
      }
      seen.add(o.evidence.headerIndex);
    });
  });
export type AnalysisReport = z.infer<typeof AnalysisReportSchema>;
