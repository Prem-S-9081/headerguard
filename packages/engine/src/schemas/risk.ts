import { z } from "zod";
import { ConfidenceSchema, SeveritySchema, untrustedText } from "./common";

export const RiskClassificationSchema = SeveritySchema;
export const RiskAssessmentSchema = z
  .object({
    classification: RiskClassificationSchema,
    summary: untrustedText(1_000),
    rationale: z.array(untrustedText(1_000)).max(50),
    contributingFindingIds: z.array(z.string()).max(200),
    correlationGroups: z
      .array(z.object({ groupId: untrustedText(100), findingIds: z.array(z.string()).min(1), note: untrustedText(1_000) }).strict())
      .max(50),
    confidence: ConfidenceSchema,
    limitations: z.array(untrustedText(1_000)).max(50),
  })
  .strict();
export type RiskAssessment = z.infer<typeof RiskAssessmentSchema>;
