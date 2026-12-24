import { z } from "zod";
import { EvidenceRefSchema, TrustAssessmentSchema, untrustedText } from "./common";
import { LIMITS } from "../limits";

export const AuthMechanismSchema = z.enum(["spf", "dkim", "dmarc", "arc", "compauth", "unknown"]);
export const AuthResultSchema = z.enum([
  "pass", "fail", "softfail", "softpass", "neutral", "none", "temperror", "permerror", "policy", "not-reported", "unrecognized",
]);
export type AuthResult = z.infer<typeof AuthResultSchema>;
export const AuthSourceHeaderSchema = z.enum([
  "authentication-results", "received-spf", "dkim-signature", "arc-authentication-results", "arc-seal", "arc-message-signature",
]);
export const AlignmentSchema = z.enum(["aligned", "not-aligned", "not-evaluable"]);

export const AuthenticationFindingSchema = z
  .object({
    mechanism: AuthMechanismSchema,
    reportedResult: AuthResultSchema,
    rawResult: untrustedText().nullable(),
    reportedBy: z
      .object({ authservId: untrustedText().nullable(), sourceHeader: AuthSourceHeaderSchema, headerIndex: z.number().int().nonnegative() })
      .strict()
      .nullable(),
    trust: TrustAssessmentSchema,
    provenance: z.literal("reported-in-header"),
    independentlyVerified: z.literal(false),
    identities: z
      .object({
        mailFromDomain: untrustedText().nullable(),
        headerFromDomain: untrustedText().nullable(),
        signingDomain: untrustedText().nullable(),
        signingSelector: untrustedText().nullable(),
      })
      .strict(),
    properties: z.record(untrustedText(), untrustedText()).refine(p => Object.keys(p).length <= LIMITS.MAX_AUTH_PROPERTIES),
    alignment: z.object({ spf: AlignmentSchema, dkim: AlignmentSchema }).strict().nullable(),
    arcInstance: z.number().int().positive().max(LIMITS.MAX_ARC_INSTANCE).nullable(),
    explanation: untrustedText(2_000),
    evidence: z.array(EvidenceRefSchema).min(1).max(LIMITS.MAX_EVIDENCE_PER_FINDING),
  })
  .strict();
export type AuthenticationFinding = z.infer<typeof AuthenticationFindingSchema>;
