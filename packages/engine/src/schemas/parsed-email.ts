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
    raw: untrustedText(),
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
    issues: z.array(ParseIssueSchema).max(LIMITS.MAX_HEADER_COUNT),
  })
  .strict();
export type ParsedEmail = z.infer<typeof ParsedEmailSchema>;
