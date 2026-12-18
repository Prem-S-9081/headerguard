import { validateInput } from "./input/handler";
import { fail, type Result } from "./input/types";
import { parseHeaderBlock } from "./parser/parse";
import { ParsedEmailSchema, type ParsedEmail } from "./schemas";

/**
 * Input Handler -> Parser, with the output re-validated against the shared schema before it leaves
 * the engine. Everything runs in-process: no network, no storage, no logging of content.
 */
export function parseEmailInput(raw: unknown): Result<ParsedEmail> {
  const validated = validateInput(raw);
  if (!validated.ok) return validated;
  try {
    const parsed = parseHeaderBlock(validated.value);
    if (!ParsedEmailSchema.safeParse(parsed).success) return fail("INTERNAL_ERROR");
    return { ok: true, value: parsed };
  } catch {
    return fail("INTERNAL_ERROR");
  }
}
