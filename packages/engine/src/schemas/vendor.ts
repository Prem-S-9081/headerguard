import { z } from "zod";
import { LIMITS } from "../limits";
import { EvidenceRefSchema, untrustedText } from "./common";
export const VendorObservationSchema = z.object({
  vendor: z.enum(["spamassassin-compatible", "unknown", "ironport-compatible", "proofpoint-compatible", "mimecast-compatible", "barracuda-compatible", "trendmicro-compatible", "ovh-compatible", "spamexperts-compatible", "cloudmark-compatible", "fireeye-compatible", "aws-ses-compatible"]),
  evidence: EvidenceRefSchema,
  trust: z.object({ level: z.literal("indeterminate"), basis: untrustedText(1000) }).strict(),
  status: z.enum(["parsed", "opaque", "malformed"]),
  fields: z.record(z.string().max(64), z.union([untrustedText(), z.number().finite(), z.array(untrustedText()).max(LIMITS.MAX_AUTH_PROPERTIES)])),
  source: untrustedText(300).nullable(),
}).strict().refine(o => Object.keys(o.fields).length <= LIMITS.MAX_AUTH_PROPERTIES && (o.status === "parsed" || Object.keys(o.fields).length === 0));
export const VendorAnalysisSchema = z.object({ observations: z.array(VendorObservationSchema).max(LIMITS.MAX_HEADER_COUNT), limitations: z.array(untrustedText(1000)).max(LIMITS.MAX_LIMITATIONS) }).strict();
