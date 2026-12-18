import { z } from "zod";
import { ConfidenceSchema, EvidenceRefSchema, SeveritySchema, untrustedText } from "./common";
import { LIMITS } from "../limits";

export const FindingCategorySchema = z.enum(["authentication", "identity", "routing", "exchange", "input"]);
export const SecurityFindingSchema = z
  .object({
    id: z.string().regex(/^F-\d{3,5}$/),
    ruleId: z.string().regex(/^DET-\d{3}$/),
    category: FindingCategorySchema,
    title: untrustedText(200),
    description: untrustedText(2_000),
    severity: SeveritySchema,
    confidence: ConfidenceSchema,
    evidence: z.array(EvidenceRefSchema).min(1).max(LIMITS.MAX_EVIDENCE_PER_FINDING),
    limitations: untrustedText(2_000),
    recommendedAction: untrustedText(2_000),
    correlationGroup: untrustedText(100).nullable(),
  })
  .strict();
export type SecurityFinding = z.infer<typeof SecurityFindingSchema>;
