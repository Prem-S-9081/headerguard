import { ParseLimitReasonSchema } from "./completeness";
import { z } from "zod";
import { LIMITS } from "../limits";
import { untrustedText } from "./common";

export const RawHeaderSchema = z
  .object({
    index: z.number().int().nonnegative(),
    name: untrustedText(LIMITS.MAX_HEADER_NAME_CHARS),
    normalizedName: untrustedText(LIMITS.MAX_HEADER_NAME_CHARS),
    rawValue: untrustedText(LIMITS.MAX_HEADER_VALUE_CHARS),
    unfoldedValue: untrustedText(LIMITS.MAX_HEADER_VALUE_CHARS),
    decodedValue: untrustedText(LIMITS.MAX_HEADER_VALUE_CHARS).nullable(),
  })
  .strict();
export type RawHeader = z.infer<typeof RawHeaderSchema>;

export const EmailAddressSchema = z
  .object({
    displayName: untrustedText().nullable(),
    address: untrustedText().nullable(),
    localPart: untrustedText().nullable(),
    domain: untrustedText().nullable(),
    sourceHeaderIndex: z.number().int().nonnegative(),
  })
  .strict();
export type EmailAddress = z.infer<typeof EmailAddressSchema>;

export const ParseIssueCodeSchema = z.enum([
  "malformed-header-line",
  "missing-expected-header",
  "duplicate-singleton-header",
  "header-too-long",
  "too-many-headers",
  "invalid-encoding",
  "ambiguous-header-boundary",
  "unparseable-address",
  "unparseable-date",
  "truncated-input",
]);

export const ParseIssueSchema = z
  .object({ code: ParseIssueCodeSchema, message: untrustedText(500), headerIndex: z.number().int().nonnegative().nullable() })
  .strict();
export type ParseIssue = z.infer<typeof ParseIssueSchema>;

const addrList = z.array(EmailAddressSchema).max(LIMITS.MAX_ADDRESSES_PER_FIELD);

export const ParsedEmailSchema = z
  .object({
    inputKind: z.enum(["raw-headers", "eml"]),
    headers: z.array(RawHeaderSchema).max(LIMITS.MAX_HEADER_COUNT),
    headerIndexByName: z.record(z.string(), z.array(z.number().int().nonnegative())),
    from: addrList,
    to: addrList,
    cc: addrList,
    replyTo: addrList,
    returnPath: addrList,
    subject: z.object({ raw: untrustedText(LIMITS.MAX_HEADER_VALUE_CHARS), decoded: untrustedText(LIMITS.MAX_HEADER_VALUE_CHARS) }).strict().nullable(),
    date: z.object({ raw: untrustedText(), iso: z.string().datetime({ offset: true }).nullable() }).strict().nullable(),
    messageId: untrustedText().nullable(),
    limitReasons: z.array(ParseLimitReasonSchema).max(ParseLimitReasonSchema.options.length),
    issues: z.array(ParseIssueSchema).max(LIMITS.MAX_HEADER_COUNT),
  })
  .strict()
  .superRefine((parsed, ctx) => {
    if (new Set(parsed.limitReasons).size !== parsed.limitReasons.length ||
        parsed.issues.some(i => (i.code === "ambiguous-header-boundary" && !parsed.limitReasons.includes("header-boundary-uncertainty")) ||
          (i.code === "invalid-encoding" && !parsed.limitReasons.includes("encoding-uncertainty")) ||
          (i.code === "header-too-long" && !parsed.limitReasons.includes("header-value-limit")) ||
          (i.code === "too-many-headers" && !parsed.limitReasons.includes("header-count-limit")) ||
          (i.message === "Further parse issues were suppressed." && !parsed.limitReasons.includes("diagnostic-limit")))) {
      ctx.addIssue({ code: "custom", path: ["limitReasons"], message: "Inconsistent parser limits." });
    }
    const fields = [["from", "from"], ["to", "to"], ["cc", "cc"], ["replyTo", "reply-to"], ["returnPath", "return-path"]] as const;
    for (const [field, name] of fields) {
      parsed[field].forEach((address, i) => {
        const header = parsed.headers[address.sourceHeaderIndex];
        if (!header || header.index !== address.sourceHeaderIndex || header.normalizedName !== name || header.name.toLowerCase() !== name) {
          ctx.addIssue({ code: "custom", path: [field, i, "sourceHeaderIndex"], message: "Invalid address evidence reference." });
        }
      });
    }
  });
export type ParsedEmail = z.infer<typeof ParsedEmailSchema>;
