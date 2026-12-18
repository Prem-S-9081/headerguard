import { z } from "zod";
import { TrustAssessmentSchema, untrustedText } from "./common";

export const RoutingHopSchema = z
  .object({
    hopIndex: z.number().int().nonnegative(),
    headerIndex: z.number().int().nonnegative(),
    rawValue: untrustedText(65_536),
    claimedFromHost: untrustedText().nullable(),
    heloName: untrustedText().nullable(),
    ipAddress: untrustedText(64).nullable(),
    byHost: untrustedText().nullable(),
    protocol: untrustedText(64).nullable(),
    timestamp: z.object({ raw: untrustedText(), iso: z.string().datetime({ offset: true }).nullable() }).strict().nullable(),
    trust: TrustAssessmentSchema,
    issues: z.array(untrustedText(500)).max(20),
  })
  .strict();
export type RoutingHop = z.infer<typeof RoutingHopSchema>;
