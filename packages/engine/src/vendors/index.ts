import { expandedRegistry, unknownSecurityHeader, type ExpandedVendor } from "./expanded";
import { LIMITS } from "../limits";
import type { ParsedEmail, RawHeader, EvidenceRef, TrustAssessment } from "../schemas";
import { evidence, incompleteHeader, unknownTrust } from "../shared/header-syntax";

export const SPAMASSASSIN_SOURCE = "https://spamassassin.apache.org/full/4.0.x/doc/spamassassin.html";
export interface VendorObservation {
  vendor: "spamassassin-compatible" | "unknown" | ExpandedVendor;
  evidence: EvidenceRef;
  trust: TrustAssessment & { level: "indeterminate" };
  status: "parsed" | "opaque" | "malformed";
  fields: Record<string, string | number | string[]>;
  source: string | null;
}
export interface VendorAnalyzer {
  names: readonly string[];
  analyze(header: RawHeader): VendorObservation;
}
const numeric = (s: string): number | null => {
  if (s.length > LIMITS.MAX_FIELD_CHARS || !/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(s)) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
};
const names = ["x-spam-status", "x-spam-level", "x-spam-flag", "x-spam-report", "x-spam-checker-version", "x-spam-score", "x-spam"] as const;
function spam(header: RawHeader): VendorObservation {
  const name = header.normalizedName;
  const generic = name === "x-spam-score" || name === "x-spam";
  const out: VendorObservation = { vendor: generic ? "unknown" : "spamassassin-compatible", evidence: evidence(header), trust: unknownTrust(), status: "opaque", fields: {}, source: generic ? null : SPAMASSASSIN_SOURCE };
  const value = header.unfoldedValue.trim();
  if (value.length > LIMITS.MAX_FIELD_CHARS || (name !== "x-spam-report" && value.includes("=?"))) return out;
  const bad = () => { out.status = "malformed"; out.fields = {}; return out; };
  // eslint-disable-next-line no-control-regex -- Reject unsafe control characters while permitting horizontal tabs.
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(value)) return bad();
  if (name === "x-spam-level") {
    if (!/^\**$/.test(value)) return bad();
    out.fields = { stars: value.length };
  } else if (name === "x-spam-flag") {
    if (!/^(yes|no)$/i.test(value)) return bad();
    out.fields = { verdict: value.toLowerCase() === "yes" ? "spam" : "nonspam" };
  } else if (name === "x-spam-status") {
    const match = /^(yes|no),\s*(.*)$/i.exec(value);
    if (!match) return bad();
    const fields: VendorObservation["fields"] = { verdict: match[1]?.toLowerCase() === "yes" ? "spam" : "nonspam" };
    const seen = new Set<string>();
    const body = match[2] ?? "";
    const tokens = [...body.matchAll(/(?:^|\s)([a-z_]+)=/gi)];
    if (!tokens.length || tokens[0]?.index !== 0) return bad();
    for (const [i, token] of tokens.entries()) {
      const key = (token[1] ?? "").toLowerCase(), val = body.slice((token.index ?? 0) + token[0].length, tokens[i+1]?.index ?? body.length).trim();
      if (!["score", "required", "tests", "autolearn", "version"].includes(key)) continue;
      if (seen.has(key) || val.length > LIMITS.MAX_FIELD_CHARS) return bad();
      seen.add(key);
      if (key === "score" || key === "required") {
        const n = numeric(val); if (n === null) return bad(); fields[key] = n;
      } else if (key === "tests") {
        const tests = val ? val.split(",").map(t => t.trim()) : [];
        if (tests.length > LIMITS.MAX_AUTH_PROPERTIES || tests.some(t => !/^[a-z0-9_]+$/i.test(t))) return bad();
        fields[key] = tests;
      } else { if (!val || /\s/.test(val)) return bad(); fields[key] = val; }
    }
    if (!seen.has("score")) return bad();
    out.fields = fields;
  } else if (name === "x-spam-checker-version") {
    const match = /^SpamAssassin\s+([^\s]+)(?:\s+\([^)]*\))?(?:\s+on\s+([^\s]+))?$/i.exec(value);
    if (!match || (match[1]?.length ?? 0) > LIMITS.MAX_FIELD_CHARS || (match[2]?.length ?? 0) > LIMITS.MAX_FIELD_CHARS) return bad();
    out.fields = { version: match[1] ?? "", ...(match[2] ? { hostname: match[2] } : {}) };
  } else if (name === "x-spam-score") {
    const n = numeric(value); if (n === null) return bad(); out.fields = { score: n };
  } else if (name === "x-spam-report") {
    const text = (header.decodedValue ?? header.unfoldedValue).trim();
    if (text.length > LIMITS.MAX_FIELD_CHARS) return out;
    out.fields = { text }; // Report prose is not interpreted as rule results.
  } else return out;
  out.status = "parsed";
  return out;
}
const registry: readonly VendorAnalyzer[] = [{ names, analyze: spam }, ...expandedRegistry];
export const vendorHeaderNames = (): string[] => registry.flatMap(a => [...a.names]);
export function analyzeVendors(parsed: ParsedEmail): { observations: VendorObservation[]; limitations: string[] } {
  const observations: VendorObservation[] = [];
  let bounded = parsed.issues.some(i => i.code === "too-many-headers" || i.code === "truncated-input");
  for (const header of parsed.headers) {
    const analyzer = registry.find(a => a.names.includes(header.normalizedName));
    if (!analyzer && !unknownSecurityHeader(header.normalizedName)) continue;
    if (observations.length >= LIMITS.MAX_HEADER_COUNT) { bounded = true; break; }
    const observation: VendorObservation = analyzer ? analyzer.analyze(header) : { vendor: "unknown", evidence: evidence(header), trust: unknownTrust(), status: "opaque", fields: {}, source: null };
    if (incompleteHeader(parsed, header) || header.unfoldedValue.trim().length > LIMITS.MAX_FIELD_CHARS || (header.normalizedName === "x-spam-report" && (header.decodedValue ?? "").trim().length > LIMITS.MAX_FIELD_CHARS)) {
      bounded = true;
      observation.status = "opaque"; observation.fields = {};
    }
    observations.push(observation);
  }
  return { observations, limitations: ["Vendor header formats do not establish vendor provenance or independent verification. Scores do not contribute to HeaderGuard risk.", ...(bounded ? ["Some vendor values or observations exceeded analysis limits or were incomplete."] : [])] };
}
