import { LIMITS } from "./limits";
import { validateInput } from "./input/handler";
import { fail, type Result } from "./input/types";
import { parseHeaderBlock } from "./parser/parse";
import { ParsedEmailSchema, AuthenticationFindingSchema, RoutingHopSchema, type ParsedEmail } from "./schemas";
import { analyzeRouting } from "./routing";
import { analyzeAuthentication } from "./authentication";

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


export interface Phase3Analysis {
  parsed: ParsedEmail;
  routing: ReturnType<typeof analyzeRouting>["hops"];
  authentication: ReturnType<typeof analyzeAuthentication>["findings"];
  limitations: string[];
}

export function analyzeEmailInput(raw: unknown): Result<Phase3Analysis> {
  const parsed = parseEmailInput(raw);
  if (!parsed.ok) return parsed;
  try {
    const routing = analyzeRouting(parsed.value);
    const auth = analyzeAuthentication(parsed.value);
    if (!routing.hops.every(h => RoutingHopSchema.safeParse(h).success) ||
        !auth.findings.every(f => AuthenticationFindingSchema.safeParse(f).success)) return fail("INTERNAL_ERROR");
    const limitations = [...routing.limitations, ...auth.limitations];
    if (limitations.length > LIMITS.MAX_LIMITATIONS) {
      limitations.splice(LIMITS.MAX_LIMITATIONS - 1, Infinity, "Additional analysis limitations omitted.");
    }
    return { ok: true, value: { parsed: parsed.value, routing: routing.hops, authentication: auth.findings,
      limitations } };
  } catch { return fail("INTERNAL_ERROR"); }
}
