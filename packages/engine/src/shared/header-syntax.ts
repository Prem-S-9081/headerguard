import { LIMITS } from "../limits";
import type { EvidenceRef, RawHeader, TrustAssessment, ParsedEmail } from "../schemas";

export const bounded = (s: string | undefined, max: number = LIMITS.MAX_FIELD_CHARS): string | null =>
  s !== undefined && s.length > 0 && s.length <= max ? s : null;

export function evidence(h: RawHeader): EvidenceRef {
  return { headerIndex: h.index, headerName: h.name, note: null };
}

export function unknownTrust(): TrustAssessment & {
  level: "indeterminate";
} {
  return {
    level: "indeterminate",
    basis: "No independently established receiving trust boundary."
  };
}

/** Linear scanner: comments are removed; quoted and bracketed delimiters are protected. */
export function scan(value: string): { parts: string[]; malformed: boolean } {
  const parts: string[] = [];
  let part = "", depth = 0, quoted = false, bracket = false, escaped = false;
  for (const c of value) {
    if (escaped) { if (!depth) part += c; escaped = false; continue; }
    if (c === "\\" && (quoted || depth > 0)) {
      if (!depth) part += c;
      escaped = true; continue;
    }
    if (depth) { if (c === "(") depth++; else if (c === ")") depth--; continue; }
    if (c === '"' && !bracket) quoted = !quoted;
    if (!quoted) {
      if (c === "(" && !bracket) { depth++; part += " "; continue; }
      if (c === "[") { if (bracket) return { parts: [], malformed: true }; bracket = true; }
      if (c === "]") { if (!bracket) return { parts: [], malformed: true }; bracket = false; }
      if (c === ")" && !bracket) return { parts: [], malformed: true };
      if (c === ";" && !bracket) { parts.push(part.trim()); part = ""; continue; }
    }
    part += c;
  }
  parts.push(part.trim());
  return { parts, malformed: depth !== 0 || quoted || bracket || escaped };
}

export function domain(value: string | null, mailboxAllowed = true): string | null {
  if (!value) return null;
  let candidate = value;
  if (mailboxAllowed && candidate.startsWith("<") && candidate.endsWith(">")) candidate = candidate.slice(1, -1);
  if (mailboxAllowed && candidate.includes("@")) {
    const pieces = candidate.split("@");
    const local = pieces[0] ?? "";
    if (pieces.length !== 2 || local.length > 64 || !local.split(".").every(p => /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+$/i.test(p))) return null;
    candidate = pieces[1] ?? "";
  }
  const s = candidate.toLowerCase();
  if (!s || s.length > 253 || !s.split(".").every(l => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return null;
  return s;
}

/** A value at the cap is conservatively treated as potentially incomplete even if diagnostics were capped. */
export function incompleteHeader(email: ParsedEmail, h: RawHeader): boolean {
  return h.rawValue.length >= LIMITS.MAX_HEADER_VALUE_CHARS || email.issues.some(i => i.code === "header-too-long" && i.headerIndex === h.index);
}

/** Microsoft sometimes encodes an entire compound report as MIME encoded words. */
export function exchangeCompoundValue(h: RawHeader): string | null {
  const raw = h.unfoldedValue;
  if (!raw.includes("=?")) return raw;
  // Do not reinterpret mixed literal/encoded syntax or incomplete decoding.
  if (!/^(?:=\?[^?\s]+\?[bBqQ]\?[^?\s]+\?=(?:[ \t]+|$))+$/.test(raw)) return null;
  const decoded = h.decodedValue;
  // eslint-disable-next-line no-control-regex -- Reject control characters in decoded header evidence.
  if (!decoded || decoded.includes("=?") || /[\x00-\x1f\x7f\ufffd]/.test(decoded) || decoded.length >= LIMITS.MAX_HEADER_VALUE_CHARS) return null;
  return decoded;
}
