import { decodeWords } from "postal-mime";
import { LIMITS } from "../limits";
import type { NormalizedInput } from "../input/types";
import type { ParsedEmail, RawHeader } from "../schemas";
import { extractAddresses } from "./addresses";
import { parseRfc5322Date } from "./date";
import { IssueSink } from "./issues";
import { tokenizeHeaderBlock } from "./tokenize";
import { lowerAscii, trimWsp, unfold } from "./text";

/** RFC 5322 §3.6: these fields may appear at most once. */
export const SINGLETONS = ["from", "sender", "reply-to", "to", "cc", "bcc", "message-id", "in-reply-to", "references", "subject", "date"] as const;
export const EXPECTED = ["from", "date", "message-id"] as const;

export function safeDecode(s: string, sink: IssueSink): string | null {
  if (s.indexOf("=?") === -1) return null;
  try {
    const decoded = decodeWords(s);
    if (decoded.length > LIMITS.MAX_HEADER_VALUE_CHARS) sink.limits.add("derived-value-limit");
    const d = decoded.slice(0, LIMITS.MAX_HEADER_VALUE_CHARS);
    return d === s ? null : d;
  } catch { return null; }
}

/** Module 2 – Email Parser. Pure and synchronous; takes validated input, never throws on content. */
export function parseHeaderBlock(input: NormalizedInput): ParsedEmail {
  const sink = new IssueSink();
  for (const i of input.issues) sink.addIssue(i);

  const { headers: tokens, truncated } = tokenizeHeaderBlock(input.headerText, sink);
  if (truncated) sink.limits.add("header-count-limit");

  const headers: RawHeader[] = tokens.map((t) => {
    const unfolded = trimWsp(unfold(t.rawValue));
    return {
      index: t.index,
      name: t.name,
      normalizedName: lowerAscii(t.name),
      rawValue: t.rawValue,
      unfoldedValue: unfolded,
      decodedValue: safeDecode(unfolded, sink),
    };
  });

  // Null-prototype map: header names are attacker-controlled ("__proto__", "constructor", ...).
  const byName: Record<string, number[]> = Object.create(null) as Record<string, number[]>;
  for (const h of headers) (byName[h.normalizedName] ??= []).push(h.index);
  const idx = (name: string): readonly number[] => byName[name] ?? [];

  if (headers.length === 0) sink.add("missing-expected-header", "No header fields were found.");
  else for (const name of EXPECTED) if (idx(name).length === 0) sink.add("missing-expected-header", `Header "${name}" is not present (not necessarily an error for partial header pastes).`);
  for (const name of SINGLETONS) {
    const found = idx(name);
    if (found.length > 1) sink.add("duplicate-singleton-header", `Header "${name}" appears ${found.length} times; RFC 5322 allows one. The first occurrence is used.`, found[1] ?? null);
  }

  const first = (name: string): RawHeader | null => headers[idx(name)[0] ?? -1] ?? null;

  const subj = first("subject");
  const dateH = first("date");
  let date: ParsedEmail["date"] = null;
  if (dateH) {
    const iso = parseRfc5322Date(dateH.unfoldedValue);
    if (iso === null) sink.add("unparseable-date", "The Date header is not a valid RFC 5322 date with a time zone.", dateH.index);
    date = { raw: dateH.unfoldedValue.slice(0, LIMITS.MAX_FIELD_CHARS), iso };
  }
  const mid = first("message-id");

  if ([dateH, mid].some(h => h && h.unfoldedValue.length > LIMITS.MAX_FIELD_CHARS)) sink.limits.add("derived-value-limit");
  return {
    inputKind: input.kind,
    headers,
    headerIndexByName: byName,
    from: extractAddresses(headers, idx("from"), sink),
    to: extractAddresses(headers, idx("to"), sink),
    cc: extractAddresses(headers, idx("cc"), sink),
    replyTo: extractAddresses(headers, idx("reply-to"), sink),
    returnPath: extractAddresses(headers, idx("return-path"), sink, true),
    subject: subj ? { raw: subj.unfoldedValue, decoded: subj.decodedValue ?? subj.unfoldedValue } : null,
    date,
    messageId: mid ? mid.unfoldedValue.slice(0, LIMITS.MAX_FIELD_CHARS) : null,
    issues: sink.items,
    limitReasons: [...sink.limits],
  };
}
