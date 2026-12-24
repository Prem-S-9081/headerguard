import { z } from "zod";

export const ParseLimitReasonSchema = z.enum([
  "header-count-limit", "header-value-limit", "address-list-limit",
  "address-value-limit", "diagnostic-limit", "derived-value-limit", "encoding-uncertainty", "header-boundary-uncertainty",
]);
export type ParseLimitReason = z.infer<typeof ParseLimitReasonSchema>;
export const AnalyzerLimitReasonSchema = z.enum(["routing-hop-limit", "authentication-finding-limit", "authentication-property-limit", "exchange-entry-limit", "detection-finding-limit", "identity-uncertainty", "authentication-uncertainty", "exchange-uncertainty"]);
export type AnalyzerLimitReason = z.infer<typeof AnalyzerLimitReasonSchema>;
export const CompletenessReasonSchema = z.enum([
  ...ParseLimitReasonSchema.options, ...AnalyzerLimitReasonSchema.options, "metadata-omitted", "vendor-observations-omitted", "header-values-omitted", "semantic-replay-unavailable",
]);
export const CompletenessSchema = z.object({
  headerAnalysis: z.enum(["complete", "incomplete"]),
  reportOutput: z.enum(["complete", "partial"]),
  reasons: z.array(CompletenessReasonSchema).max(CompletenessReasonSchema.options.length),
}).strict();
export const INCOMPLETE_WARNING = "Incomplete header analysis: identity uncertainty, encoding uncertainty or header-boundary uncertainty, authentication or Exchange uncertainty, truncation or suppressed diagnostics may affect the evidence; additional indicators may be unexamined.";
