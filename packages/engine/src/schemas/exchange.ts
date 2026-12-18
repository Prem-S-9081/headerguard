import { z } from "zod";
import { InterpretationSchema, TrustAssessmentSchema, untrustedText } from "./common";
import { LIMITS } from "../limits";

export const ExchangeSignalKindSchema = z.enum(["spam", "phishing", "authentication", "routing", "other"]);
export const ExchangeEntrySchema = z
  .object({
    headerName: untrustedText(LIMITS.MAX_HEADER_NAME_CHARS),
    headerIndex: z.number().int().nonnegative(),
    key: untrustedText().nullable(),
    rawValue: untrustedText(LIMITS.MAX_HEADER_VALUE_CHARS),
    signalKind: ExchangeSignalKindSchema,
    interpretation: InterpretationSchema,
  })
  .strict();
export type ExchangeEntry = z.infer<typeof ExchangeEntrySchema>;

export const ExchangeAnalysisSchema = z
  .object({
    present: z.boolean(),
    trust: TrustAssessmentSchema,
    entries: z.array(ExchangeEntrySchema).max(LIMITS.MAX_HEADER_COUNT),
    scl: ExchangeEntrySchema.nullable(),
    pcl: ExchangeEntrySchema.nullable(),
    networkMessageId: ExchangeEntrySchema.nullable(),
    authAs: ExchangeEntrySchema.nullable(),
    authSource: ExchangeEntrySchema.nullable(),
    notes: z.array(untrustedText(1_000)).max(50),
  })
  .strict();
export type ExchangeAnalysis = z.infer<typeof ExchangeAnalysisSchema>;
