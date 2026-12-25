import { LIMITS } from "../limits";
import { AuthMechanismSchema, AuthResultSchema, AuthSourceHeaderSchema } from "../schemas";
import type { AuthenticationFinding, AuthResult, ParsedEmail, RawHeader } from "../schemas";
import { bounded, domain, evidence, scan, unknownTrust, incompleteHeader } from "../shared/header-syntax";

type Finding = AuthenticationFinding;
function result(raw: string | null, mechanism: Finding["mechanism"], source: string): AuthResult {
  if (raw === null) return "not-reported";
  const r = AuthResultSchema.safeParse(raw.toLowerCase());
  const allowed: Record<Finding["mechanism"], readonly string[]> = {
    spf: ["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"],
    dkim: ["pass", "fail", "neutral", "none", "policy", "temperror", "permerror"],
    dmarc: ["pass", "fail", "none", "temperror", "permerror"],
    arc: ["pass", "fail", "none"], compauth: ["pass", "fail", "softpass", "none"], unknown: [],
  };
  return r.success && (source === "arc-seal" ? allowed.arc : allowed[mechanism]).includes(r.data) ? r.data : "unrecognized";
}
// Preserve the old dot-capture semantics without retrying trailing whitespace.
function tagValue(value: string | undefined): string | undefined {
  const trimmed = value?.trimEnd();
  return trimmed !== undefined && !/[\r\n\u2028\u2029]/.test(trimmed) ? trimmed : undefined;
}
function properties(text: string, tags: boolean, warn: () => void, onPropertyLimit: () => void): Record<string, string> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  const re = /^\s*([a-z][a-z0-9_.-]*)\s*=\s*([\s\S]*)$/i; // value trimmed below: a lazy "(.*?)\s*$" is quadratic on long whitespace runs
  // Tokenize quoted values as a unit, including unknown tokens, to avoid parsing
  // a property embedded inside an unrelated quoted string.
  const tokens: string[] = [];
  let token = "", quoted = false, escaped = false;
  for (const c of text) {
    if (escaped) { token += c; escaped = false; continue; }
    if (quoted && c === "\\") { token += c; escaped = true; continue; }
    if (c === '"') quoted = !quoted;
    if (!quoted && /\s/.test(c)) { if (token) tokens.push(token); token = ""; }
    else token += c;
  }
  if (token) tokens.push(token);
  const joined: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    let t = tokens[i] ?? "";
    if (tokens[i + 1] === "=") { t += "="; i++; }
    if (t.endsWith("=") && tokens[i + 1] !== undefined) t += tokens[++i];
    else if (!t.includes("=") && tokens[i + 1]?.startsWith("=")) t += tokens[++i];
    joined.push(t);
  }
  const matches = (tags ? scan(text).parts : joined).flatMap(p => {
    const m = re.exec(p); return m && tagValue(m[2]) !== undefined ? [m] : [];
  });
  const seen = new Set<string>();
  for (const m of matches) {
    const k = bounded(m[1]);
    const v = bounded(tagValue(m[2]));
    if (!k) { if ((m[1]?.length ?? 0) > LIMITS.MAX_FIELD_CHARS) onPropertyLimit(); warn(); continue; }
    const key = k.toLowerCase();
    if (seen.has(key)) { delete out[key]; warn(); continue; }
    seen.add(key);
    if (v !== null && Object.keys(out).length < LIMITS.MAX_AUTH_PROPERTIES) out[key] = v.replace(/^"|"$/g, "");
    else { if (Object.keys(out).length >= LIMITS.MAX_AUTH_PROPERTIES || (tagValue(m[2])?.length ?? 0) > LIMITS.MAX_FIELD_CHARS) onPropertyLimit(); warn(); }
  }
  return out;
}
/** Inspect the complete scanned tag list, independently of the bounded property map. */
function arcSealVerdict(parts: string[]): { raw: string | null; invalid: boolean } {
  const tags = parts.filter(part => /^cv(?:\s|=|$)/i.test(part));
  if (tags.length === 0) return { raw: null, invalid: false };
  if (tags.length !== 1) return { raw: null, invalid: true };
  const match = /^cv\s*=\s*([\s\S]*)$/i.exec(tags[0] ?? "");
  const raw = bounded(tagValue(match?.[1]));
  return { raw, invalid: raw === null };
}
function instance(s: string | undefined): number | null {
  if (!s || !/^[1-9]\d{0,8}$/.test(s)) return null;
  return Number(s) <= LIMITS.MAX_ARC_INSTANCE ? Number(s) : null;
}
function make(h: RawHeader, source: NonNullable<Finding["reportedBy"]>["sourceHeader"], mechanism: Finding["mechanism"], raw: string | null, authservId: string | null, p: Record<string, string>, arcInstance: number | null, invalidVerdict = false): Finding {
  const reportedResult = invalidVerdict ? "unrecognized" : result(raw, mechanism, source);
  return { mechanism, reportedResult, rawResult: raw, reportedBy: { authservId, sourceHeader: source, headerIndex: h.index },
    trust: unknownTrust(), provenance: "reported-in-header", independentlyVerified: false,
    identities: { mailFromDomain: domain(p["smtp.mailfrom"] ?? p["envelope-from"] ?? null), headerFromDomain: domain(p["header.from"] ?? null, false), signingDomain: domain(p["header.d"] ?? p.d ?? null, false), signingSelector: bounded(p["header.s"] ?? p.s) },
    properties: p, alignment: null, arcInstance,
    explanation: invalidVerdict ? "Reported verdict is malformed, ambiguous or exceeds field limit; see raw evidence." : raw === null ? "Signature or header observed; no verification verdict established." : mechanism === "compauth" ? "Vendor-reported composite authentication assertion; not independently verified or equivalent to SPF, DKIM or DMARC." : "Header-reported assertion; not independently verified.", evidence: [evidence(h)] };
}
export interface AuthenticationDiagnostic { headerIndex: number; kind: "malformed-or-incomplete" }
export function analyzeAuthentication(email: ParsedEmail, onLimit: () => void = () => {}, onPropertyLimit: () => void = () => {}, onUncertainty: () => void = () => {}): { findings: Finding[]; limitations: string[]; diagnostics: AuthenticationDiagnostic[] } {
  const diagnostics: AuthenticationDiagnostic[] = [];
  const findings: Finding[] = [];
  const limitations = ["Authentication assertions are unverified; no trusted receiving boundary or DNS policy is established.", "Alignment is limited to exact domain matches; relaxed alignment is not evaluated."];
  const note = (s: string): void => { if (limitations.length < LIMITS.MAX_LIMITATIONS - 2 && !limitations.includes(s)) limitations.push(s); else if (!limitations.includes(s) && !limitations.includes("Additional authentication diagnostics omitted.")) limitations.push("Additional authentication diagnostics omitted."); };
  const fromHeader = email.headers.find(h => h.normalizedName === "from");
  const from = email.from.length === 1 && email.headers.filter(h => h.normalizedName === "from").length === 1 && fromHeader && !incompleteHeader(email, fromHeader) ? domain(email.from[0]?.address ?? null) : null;
  let capped = false;
  const add = (f: Finding): void => {
    if (findings.length >= LIMITS.MAX_AUTH_FINDINGS) { capped = true; onLimit(); return; }
    const exact = (d: string | null): "aligned" | "not-evaluable" => from && d === from ? "aligned" : "not-evaluable";
    if ((f.mechanism === "spf" || f.mechanism === "dkim") && f.reportedBy?.sourceHeader === "authentication-results") {
      f.alignment = { spf: f.mechanism === "spf" && f.reportedResult === "pass" ? exact(f.identities.mailFromDomain) : "not-evaluable", dkim: f.mechanism === "dkim" && f.reportedResult === "pass" ? exact(f.identities.signingDomain) : "not-evaluable" };
      if (f.alignment.spf === "aligned" || f.alignment.dkim === "aligned") {
        const header = email.headers.find(h => h.index === email.from[0]?.sourceHeaderIndex);
        if (header) f.evidence.push(evidence(header));
      }
    }
    findings.push(f);
  };
  for (const h of email.headers) {
    if (capped) break;
    const src = AuthSourceHeaderSchema.safeParse(h.normalizedName);
    if (!src.success) continue;
    const source = src.data;
    const diagnose = (message: string): void => {
      onUncertainty();
      if (diagnostics.length < LIMITS.MAX_HEADER_COUNT && diagnostics[diagnostics.length - 1]?.headerIndex !== h.index) diagnostics.push({ headerIndex: h.index, kind: "malformed-or-incomplete" });
      note(message);
    };
    if (incompleteHeader(email, h)) { diagnose(`Header ${h.index}: potentially truncated authentication evidence; skipped.`); continue; }
    const warn = () => diagnose(`Header ${h.index}: ambiguous or omitted authentication properties.`);
    const { parts, malformed } = scan(h.unfoldedValue);
    if (malformed) { diagnose(`Header ${h.index}: malformed authentication syntax; skipped.`); continue; }
    if (source === "authentication-results" || source === "arc-authentication-results") {
      const arc = source === "arc-authentication-results";
      const i = arc ? instance(/^i\s*=\s*(\d+)$/i.exec(parts.shift() ?? "")?.[1]) : null;
      // Exchange Online may omit the reporter. Preserve the first assertion,
      // but do not infer a receiving service or elevate trust.
      const firstIsVerdict = !arc && /^[a-z][a-z0-9_-]*(?:\/\d+)?\s*=/i.test(parts[0] ?? "");
      const server = firstIsVerdict ? null : bounded(/^("(?:\\.|[^"\\])*"|[^\s=]+)(?:\s+\d+)?$/.exec(parts.shift() ?? "")?.[1]?.replace(/^"|"$/g, ""));
      if (!server || (arc && i === null)) diagnose(`Header ${h.index}: missing reporter or invalid ARC instance.`);
      for (const part of parts) {
        if (capped) break;
        if (!part) continue;
        if (part.toLowerCase() === "none") { note(`Header ${h.index}: reporter states no authentication results.`); continue; }
        const m = /^([a-z][a-z0-9_-]*)(?:\/\d+)?\s*=\s*([^\s]+)(?:\s+|$)/i.exec(part);
        if (!m) { diagnose(`Header ${h.index}: malformed authentication result.`); continue; }
        const mech = AuthMechanismSchema.safeParse(m[1]?.toLowerCase());
        const p = properties(part.slice(m[0].length), false, warn, onPropertyLimit);
        if (!mech.success && m[1]) { if (Object.keys(p).length >= LIMITS.MAX_AUTH_PROPERTIES) { delete p[Object.keys(p)[0] ?? ""]; onPropertyLimit(); warn(); } p["reported-mechanism"] = m[1].slice(0, LIMITS.MAX_FIELD_CHARS); }
        add(make(h, source, mech.success ? mech.data : "unknown", bounded(m[2]), server, p, i, bounded(m[2]) === null));
      }
    } else if (source === "received-spf") {
      const first = parts[0] ?? "";
      const m = /^([^\s]+)(?:\s+|$)/.exec(first);
      const p = properties([first.slice(m?.[0].length ?? 0), ...parts.slice(1)].join(" "), false, warn, onPropertyLimit);
      add(make(h, source, "spf", bounded(m?.[1]), bounded(p.receiver), p, null, m !== null && bounded(m[1]) === null));
    } else {
      const p = properties(h.unfoldedValue, true, warn, onPropertyLimit);
      const arc = source !== "dkim-signature";
      const i = arc ? instance(p.i) : null;
      if (arc && i === null) diagnose(`Header ${h.index}: invalid or missing ARC instance.`);
      const verdict = source === "arc-seal" ? arcSealVerdict(parts) : { raw: null, invalid: false };
      if (verdict.invalid) warn();
      add(make(h, source, arc ? "arc" : "dkim", verdict.raw, null, p, i, verdict.invalid));
    }
  }
  if (capped) limitations.push("Authentication finding limit reached; additional results may be omitted.");
  if (!findings.length) note("No usable authentication assertions; insufficient evidence.");
  return { findings, limitations, diagnostics };
}
