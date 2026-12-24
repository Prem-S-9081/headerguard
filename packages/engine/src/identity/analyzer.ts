import { LIMITS } from "../limits";
import type {
  AuthenticationFinding,
  EmailAddress,
  EvidenceRef,
  ParsedEmail,
} from "../schemas";
import {
  domain,
  evidence,
  incompleteHeader,
} from "../shared/header-syntax";

export interface IdentitySignal {
  kind:
    | "reply-to-domain-mismatch"
    | "return-path-domain-mismatch"
    | "authentication-domain-mismatch"
    | "conflicting-from"
    | "multiple-from-mailboxes"
    | "display-name-mismatch"
    | "display-local-part-mismatch";

  evidence: EvidenceRef[];
}

export interface IdentityAnalysis {
  signals: IdentitySignal[];
  limitations: string[];
}

// URL hostname conversion is local WHATWG IDNA processing, not a lookup.
// Reject URL syntax before conversion and avoid numeric-host reinterpretation.
function identityDomain(mailbox: string | null): string | null {
  if (!mailbox || !mailbox.includes("@")) return null;
  const strict = domain(mailbox);
  if (strict) return strict;
  const at = mailbox.lastIndexOf("@");
  if (at <= 0 || !domain(mailbox.slice(0, at) + "@example.invalid")) return null;
  const host = mailbox.slice(at + 1);
  // eslint-disable-next-line no-control-regex -- ASCII boundary is intentional for internationalized mailbox detection.
  if (host.length > 253 || !/[^\x00-\x7f]/.test(host) ||
      !/^[\p{L}\p{M}\p{N}.-]+$/u.test(host) || host.endsWith(".")) return null;
  const URLCtor = (globalThis as unknown as { URL?: new (value: string) => { hostname: string } }).URL;
  if (!URLCtor) return null;
  try { return domain(new URLCtor("https://" + host + ".invalid").hostname.replace(/\.invalid$/, ""), false); }
  catch { return null; }
}

// Inspect the retained syntax before trusting a permissively parsed mailbox.
// Ignore quoted strings, comments and domain literals; commas and group
// delimiters separate mailboxes only outside angle addresses.
function ambiguousAngles(value: string): boolean {
  let quoted = false, comment = 0, literal = false, angle = false, closed = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i]!;
    if ((quoted || comment || literal) && c === "\\") { i++; continue; }
    if (comment) {
      if (c === "(") comment++;
      else if (c === ")") comment--;
      continue;
    }
    if (quoted) { if (c === '"') quoted = false; continue; }
    if (literal) { if (c === "]") literal = false; continue; }
    if (c === "(") { comment = 1; continue; }
    if (!angle && (c === "," || c === ";")) { closed = false; continue; }
    if (closed && !/^[ \t\r\n]$/.test(c)) return true;
    if (c === '"') { quoted = true; continue; }
    if (c === "[") { literal = true; continue; }
    if (c === "<") { if (angle) return true; angle = true; }
    else if (c === ">") { if (!angle) return true; angle = false; closed = true; }
  }
  return angle || quoted || comment !== 0 || literal;
}

function identities(email: ParsedEmail, name: string, addresses: EmailAddress[], onUncertainty: () => void): EmailAddress[] {
  const headers = email.headers.filter(h => h.normalizedName === name);
  const complete = new Set(headers.filter(h => !incompleteHeader(email, h)).map(h => h.index));
  const valid = addresses.filter(a => complete.has(a.sourceHeaderIndex) &&
    a.address && a.address.length < LIMITS.MAX_FIELD_CHARS && identityDomain(a.address));
  if (headers.some(h => ambiguousAngles(h.unfoldedValue)) ||
      headers.length > 1 || headers.length !== complete.size || valid.length !== addresses.length ||
      headers.some(h => !valid.some(a => a.sourceHeaderIndex === h.index))) onUncertainty();
  // Retain candidates for warnings; singleIdentity separately establishes uniqueness.
  return valid;
}

function singleIdentity(
  email: ParsedEmail,
  name: string,
  addresses: EmailAddress[],
): EmailAddress | null {
  const headers = email.headers.filter(
    (header) => header.normalizedName === name,
  );

  const header = headers[0];
  const address = addresses[0];

  if (
    headers.length !== 1 ||
    addresses.length !== 1 ||
    !header ||
    !address ||
    !address.address ||
    address.address.length >= LIMITS.MAX_FIELD_CHARS ||
    address.sourceHeaderIndex !== header.index ||
    incompleteHeader(email, header) ||
    !identityDomain(address.address)
  ) {
    return null;
  }

  return address;
}

function references(
  email: ParsedEmail,
  indexes: number[],
): EvidenceRef[] {
  const selected = new Set(indexes);

  return email.headers
    .filter((header) => selected.has(header.index))
    .slice(0, LIMITS.MAX_EVIDENCE_PER_FINDING)
    .map(evidence);
}

export function analyzeIdentity(
  email: ParsedEmail,
  authentication: readonly AuthenticationFinding[] = [],
  onUncertainty: () => void = () => {},
): IdentityAnalysis {
  const signals: IdentitySignal[] = [];

  const limitations = [
    "Identity comparisons use reported header values.",
    "Different domains can represent legitimate mailing services or forwarding.",
    "Organizational domain ownership is not independently established.",
  ];

  const from = singleIdentity(
    email,
    "from",
    email.from,
  );

  const fromDomain = identityDomain(from?.address ?? null);
  const authors = identities(email, "from", email.from, onUncertainty);
  const replies = identities(email, "reply-to", email.replyTo, onUncertainty);
  const authorDomains = new Set(authors.map(a => identityDomain(a.address)));
  const foreignReply = replies.find(a => authorDomains.size > 1 || !authorDomains.has(identityDomain(a.address)));
  if (authors.length && foreignReply) {
    signals.push({ kind: "reply-to-domain-mismatch", evidence: references(email,
      [authors.find(a => identityDomain(a.address) !== identityDomain(foreignReply.address))!.sourceHeaderIndex, foreignReply.sourceHeaderIndex]) });
  }
  const returnPath = singleIdentity(email, "return-path", email.returnPath);
  const returnDomain = identityDomain(returnPath?.address ?? null);
  if (from && fromDomain && returnPath && returnDomain && fromDomain !== returnDomain) {
    signals.push({ kind: "return-path-domain-mismatch", evidence: references(email,
      [from.sourceHeaderIndex, returnPath.sourceHeaderIndex]) });
  }
  if (email.replyTo.length && replies.length !== email.replyTo.length) {
    limitations.push("Some Reply-To identities could not be compared; the field may be ambiguous or unsupported.");
  }
  const authorCounts = new Map<number, number>();
  for (const a of email.from) authorCounts.set(a.sourceHeaderIndex, (authorCounts.get(a.sourceHeaderIndex) ?? 0) + 1);
  const multiAuthor = authors.find(a => (authorCounts.get(a.sourceHeaderIndex) ?? 0) > 1);
  if (multiAuthor) {
    signals.push({ kind: "multiple-from-mailboxes", evidence: references(email, [multiAuthor.sourceHeaderIndex]) });
  }

  const fromHeaders = email.headers.filter(
    (header) =>
      header.normalizedName === "from" &&
      !incompleteHeader(email, header),
  );

  if (
    new Set(
      fromHeaders.map(
        (header) => header.unfoldedValue.trim(),
      ),
    ).size > 1
  ) {
    signals.push({
      kind: "conflicting-from",
      evidence: [fromHeaders[0]!, fromHeaders.find(h => h.unfoldedValue.trim() !== fromHeaders[0]!.unfoldedValue.trim())!].map(evidence),
    });
  }

  // Compare explicit mailbox text, including angle-bracketed names, not brands.
  const displaySignals = new Map<IdentitySignal["kind"], Set<number>>();
  function recordDisplay(kind: IdentitySignal["kind"], index: number): void {
    const indexes = displaySignals.get(kind) ?? new Set<number>();
    if (indexes.size < LIMITS.MAX_EVIDENCE_PER_FINDING) indexes.add(index);
    displaySignals.set(kind, indexes);
  }
  const singleFromField = email.headers.filter(h => h.normalizedName === "from").length === 1;
  for (const author of authors) {
    const actualDomain = identityDomain(author.address);
    const display = author.displayName?.trim();
    if (!display || !actualDomain) continue;
    // Normalize only display candidates, never the actual mailbox identity.
    const normalized = display.normalize("NFKC").replace(/\u3002/g, ".");
    const candidates = normalized.split(/[\s<>()[\]"“”]+/u)
      .map(c => {
        let start = 0, end = c.length;
        const punctuation = "',:;.!?";
        while (start < end && punctuation.includes(c[start]!)) start++;
        while (end > start && punctuation.includes(c[end - 1]!)) end--;
        return c.slice(start, end);
      })
      .filter(c => c.includes("@"));
    if (normalized.includes("@") && (!candidates.length || candidates.some(c => !identityDomain(c)))) onUncertainty();
    const foreign = candidates.some(c => { const d = identityDomain(c); return d && d !== actualDomain; });
    if (foreign) recordDisplay("display-name-mismatch", author.sourceHeaderIndex);
    else if (singleFromField &&
      candidates.some(c => identityDomain(c) === actualDomain &&
      c.split("@")[0]!.toLowerCase() !== author.address!.split("@")[0]!.toLowerCase())) {
      recordDisplay("display-local-part-mismatch", author.sourceHeaderIndex);
    }
  }

  for (const [kind, indexes] of displaySignals) {
    signals.push({ kind, evidence: references(email, [...indexes]) });
  }

  // Compare reported identities, not organizational alignment.
  if (from && fromDomain) {
    const seen = new Set<number>();
    for (const assertion of authentication.slice(0, LIMITS.MAX_AUTH_FINDINGS)) {
      if (assertion.reportedBy?.sourceHeader !== "authentication-results") continue;
      const header = email.headers.find(h => h.index === assertion.reportedBy?.headerIndex);
      if (!header || header.normalizedName !== "authentication-results" || seen.has(header.index) || incompleteHeader(email, header) ||
          !assertion.evidence.some(ref => ref.headerIndex === header.index &&
            ref.headerName === header.name)) continue;
      const candidate = assertion.mechanism === "spf" ? assertion.identities.mailFromDomain :
        assertion.mechanism === "dkim" ? assertion.identities.signingDomain :
        assertion.mechanism === "dmarc" ? assertion.identities.headerFromDomain : null;
      const reported = candidate ? identityDomain("identity@" + candidate) : null;
      if (reported && reported !== fromDomain) {
        seen.add(header.index);
        signals.push({ kind: "authentication-domain-mismatch",
          evidence: references(email, [from.sourceHeaderIndex, header.index]) });
      }
    }
  }

  if (!from) {
    limitations.push(
      "A unique, complete From identity could not be established.",
    );
  }

  return {
    signals,
    limitations,
  };
}