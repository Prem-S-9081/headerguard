import { z } from "zod";
import { LIMITS } from "../limits";
import { EvidenceRefSchema, untrustedText } from "./common";
export const MetadataAnalysisSchema = z.object({
  observations: z.array(z.object({
    category: z.enum(["infrastructure", "threading", "list", "mime", "delivery"]),
    evidence: EvidenceRefSchema,
    trust: z.object({ level: z.literal("indeterminate"), basis: untrustedText(1000) }).strict(),
    status: z.enum(["reported", "opaque"]),
    value: untrustedText().nullable(),
    fields: z.record(z.string().max(64), untrustedText()).optional(),
  }).strict().refine(o => o.status === "opaque" ? o.value === null && Object.keys(o.fields ?? {}).length === 0 : o.value !== null)).max(LIMITS.MAX_HEADER_COUNT),
  limitations: z.array(untrustedText(1000)).max(LIMITS.MAX_LIMITATIONS),
}).strict();
