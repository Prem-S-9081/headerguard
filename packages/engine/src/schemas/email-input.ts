import { z } from "zod";
import { LIMITS } from "../limits";

const RawHeadersInputSchema = z
  .object({ kind: z.literal("raw-headers"), text: z.string().min(1).max(LIMITS.MAX_HEADER_TEXT_CHARS) })
  .strict();

const EmlInputSchema = z
  .object({
    kind: z.literal("eml"),
    fileName: z.string().max(LIMITS.MAX_FILENAME_CHARS).regex(/^[^\\/\u0000-\u001f]+$/, "invalid file name").nullable(),
    bytes: z
      .instanceof(Uint8Array)
      .refine((b) => b.byteLength > 0, "empty file")
      .refine((b) => b.byteLength <= LIMITS.MAX_EML_BYTES, "file too large"),
  })
  .strict();

export const EmailInputSchema = z.discriminatedUnion("kind", [RawHeadersInputSchema, EmlInputSchema]);
export type EmailInput = z.infer<typeof EmailInputSchema>;
