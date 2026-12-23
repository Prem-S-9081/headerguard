import { z } from "zod";
import { LIMITS } from "../limits";

const RawHeadersInputSchema = z
  .object({ kind: z.literal("raw-headers"), text: z.string().min(1).max(LIMITS.MAX_HEADER_TEXT_CHARS) })
  .strict();

// Portable basename policy; never treat the supplied name as a filesystem path.
function safeFileName(name: string): boolean {
  if (name !== name.trim() || /[. ]$/.test(name) || /[<>:"/\\|?*\p{Cc}\p{Cf}\p{Cs}]/u.test(name)) return false;
  const stem = name.split(".")[0]!.trimEnd();
  return !/^(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$)$/i.test(stem);
}

const EmlInputSchema = z
  .object({
    kind: z.literal("eml"),
    fileName: z.string().min(1).max(LIMITS.MAX_FILENAME_CHARS).refine(safeFileName, "invalid file name").nullable(),
    bytes: z
      .instanceof(Uint8Array)
      .refine((b) => b.byteLength > 0, "empty file")
      .refine((b) => b.byteLength <= LIMITS.MAX_EML_BYTES, "file too large"),
  })
  .strict();

export const EmailInputSchema = z.discriminatedUnion("kind", [RawHeadersInputSchema, EmlInputSchema]);
export type EmailInput = z.infer<typeof EmailInputSchema>;
