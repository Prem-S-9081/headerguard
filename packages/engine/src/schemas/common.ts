import { z } from "zod";
import { LIMITS } from "../limits";

/** Every string derived from an email is untrusted. Bounded here; escaped at render/export. */
export const untrustedText = (max: number = LIMITS.MAX_FIELD_CHARS) => z.string().max(max);

export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "informational"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const ConfidenceSchema = z.enum(["high", "medium", "low"]);
export type Confidence = z.infer<typeof ConfidenceSchema>;

/** Canonical reference into parsed.headers; raw text is resolved from that header. */
export const EvidenceRefSchema = z
  .object({
    headerIndex: z.number().int().nonnegative(),
    headerName: untrustedText(LIMITS.MAX_HEADER_NAME_CHARS),
    note: untrustedText(500).nullable(),
  })
  .strict();
export type EvidenceRef = z.infer<typeof EvidenceRefSchema>;

export const TrustLevelSchema = z.enum(["trusted-boundary", "before-boundary", "conflicting", "indeterminate"]);
export const TrustAssessmentSchema = z.object({ level: TrustLevelSchema, basis: untrustedText(1_000) }).strict();
export type TrustAssessment = z.infer<typeof TrustAssessmentSchema>;

export const InterpretationSchema = z.discriminatedUnion("status", [
  z.object({ status: z.literal("documented"), meaning: untrustedText(1_000), source: untrustedText(300) }).strict(),
  z.object({ status: z.literal("unknown") }).strict(),
]);
export type Interpretation = z.infer<typeof InterpretationSchema>;
