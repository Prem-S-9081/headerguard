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

export const AnalysisReportSchema = z
  .object({
    schemaVersion: z.literal("1.0"),
    reportId: z.string().regex(/^hg-[a-z0-9]{16,32}$/),
    engineVersion: untrustedText(32),
    generatedAt: z.string().datetime({ offset: true }),
    input: z.object({ kind: z.enum(["raw-headers", "eml"]), sizeBytes: z.number().int().nonnegative() }).strict(),
    parsed: ParsedEmailSchema,
    authentication: z.array(AuthenticationFindingSchema).max(LIMITS.MAX_AUTH_FINDINGS),
    exchange: ExchangeAnalysisSchema,
    vendors: VendorAnalysisSchema.optional(),
    routing: z.array(RoutingHopSchema).max(LIMITS.MAX_HOPS),
    findings: z.array(SecurityFindingSchema).max(LIMITS.MAX_FINDINGS),
    risk: RiskAssessmentSchema,
    independentChecksPerformed: z.tuple([]),
    limitations: z.array(untrustedText(1_000)).min(1).max(LIMITS.MAX_LIMITATIONS),
  })
  .strict()
  .superRefine((report, ctx) => {
    const headers = new Map(report.parsed.headers.map(h => [h.index, h]));
    const seen = new Set<number>();
    report.vendors?.observations.forEach((o, i) => {
      const h = headers.get(o.evidence.headerIndex);
      if (!h || h.name !== o.evidence.headerName || h.rawValue !== o.evidence.rawValue || seen.has(o.evidence.headerIndex)) {
        ctx.addIssue({ code: "custom", path: ["vendors", "observations", i, "evidence"], message: "Invalid or repeated vendor evidence reference." });
      }
      seen.add(o.evidence.headerIndex);
    });
  });
export type AnalysisReport = z.infer<typeof AnalysisReportSchema>;
