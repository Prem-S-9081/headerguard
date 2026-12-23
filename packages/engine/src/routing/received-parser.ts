import type { RawHeader, RoutingHop } from "../schemas";
import { parseRfc5322Date } from "../parser/date";
import { bounded, evidence, scan, unknownTrust } from "../shared/header-syntax";
import { extractIp } from "./ip-address";

export function parseReceived(h: RawHeader, hopIndex: number, incomplete = false): RoutingHop {
  const { parts, malformed } = scan(h.unfoldedValue);
  // A malformed scan is never valid evidence; tokenizing it is also quadratic on unterminated quotes.
  const trace = malformed ? "" : (parts[0] ?? "");
  const issues: string[] = [];
  const tokens = trace.match(/"(?:\\.|[^"\\])*"|\[[^\]]*\]|[^\s"\[\]]+/g) ?? [];
  const clauses = new Map<string, string>();
  let ambiguous = false;
  for (let i = 0; i < tokens.length; i++) {
    const key = tokens[i]?.toLowerCase() ?? "";
    if (!/^(from|by|with|via|id|for)$/.test(key)) continue;
    const value = tokens[++i];
    if (!value || clauses.has(key) || /^(from|by|with|via|id|for)$/i.test(value)) ambiguous = true;
    else clauses.set(key, value);
  }
  const valid = !incomplete && !malformed && !ambiguous && clauses.has("by");
  const host = (key: string) => {
    const value = clauses.get(key);
    return valid && value && /^(?:[a-z0-9][a-z0-9.-]*|\[[a-z0-9:.]+\])$/i.test(value) ? bounded(value) : null;
  };
  const from = host("from");
  const by = host("by");
  const p = clauses.get("with");
  const protocol = valid && p && /^[a-z0-9-]+$/i.test(p) ? bounded(p, 64) : null;
  // Only accept address literals in the initial from clause, including its comments.
  const prefix = valid && from ? /^\s*from\s+(?:[a-z0-9.-]+|\[[^\]]+\])(?:\s*\([^()"\r\n]*\))*/i.exec(h.unfoldedValue)?.[0] : undefined;
  const ip = valid && from && prefix ? extractIp(prefix) : null;
  if (incomplete) issues.push("Potentially truncated Received evidence; fields suppressed.");
  const rawDate = valid && parts.length === 2 ? bounded(parts[1]) : null;
  const iso = rawDate ? parseRfc5322Date(rawDate) : null;
  if (malformed || !by || parts.length !== 2) issues.push("Malformed or incomplete Received trace.");
  if (!iso) issues.push("Missing or unparseable timestamp.");
  const tls = /^(?:ESMTPS|ESMTPSA|SMTPS|LMTPS)$/i.test(protocol ?? "");
  return { hopIndex, headerIndex: h.index, rawValue: h.rawValue, claimedFromHost: from,
    heloName: null, ipAddress: ip,
    byHost: by, protocol, timestamp: rawDate ? { raw: rawDate, iso } : null,
    evidence: evidence(h), encryption: tls ? "tls-reported" : "unknown", delayMs: null,
    trust: unknownTrust(), issues };
}
