import { addressParser } from "postal-mime";
import { LIMITS } from "../limits";
import type { EmailAddress, RawHeader } from "../schemas";
import { excerpt, type IssueSink } from "./issues";

interface PmAddress { name?: string; address?: string; group?: PmAddress[] }

function flatten(list: PmAddress[], sink: IssueSink, depth = 0, out: PmAddress[] = []): PmAddress[] {
  for (const a of list) {
    if (Array.isArray(a.group)) { if (depth < 3) flatten(a.group, sink, depth + 1, out); else sink.limits.add("address-list-limit"); }
    else out.push(a);
    if (out.length > LIMITS.MAX_ADDRESSES_PER_FIELD) break;
  }
  return out;
}

function split(address: string): { localPart: string; domain: string } | null {
  const at = address.lastIndexOf("@");
  if (at <= 0 || at === address.length - 1) return null;
  const domain = address.slice(at + 1);
  for (let i = 0; i < domain.length; i++) {
    const c = domain.charCodeAt(i);
    if (c <= 0x20 || c === 0x3c || c === 0x3e || c === 0x22 || c === 0x40 || c === 0x7f) return null;
  }
  return { localPart: address.slice(0, at), domain: domain.toLowerCase() };
}

const bound = (s: string): string => s.slice(0, LIMITS.MAX_FIELD_CHARS);

/**
 * Extracts addresses from every header in `headerIndexes` (duplicates included, in message order).
 * Display names are returned as text: no HTML interpretation happens here or anywhere in the engine.
 */
export function extractAddresses(headers: readonly RawHeader[], headerIndexes: readonly number[], sink: IssueSink, allowEmptyAddress = false): EmailAddress[] {
  const out: EmailAddress[] = [];
  for (const idx of headerIndexes) {
    const h = headers[idx];
    if (!h) continue;
    let parsed: PmAddress[];
    try { parsed = flatten(addressParser(h.unfoldedValue), sink); }
    catch { sink.add("unparseable-address", `Could not parse addresses in "${h.name}".`, h.index); continue; }
    for (const a of parsed) {
      if (out.length >= LIMITS.MAX_ADDRESSES_PER_FIELD) {
        sink.limits.add("address-list-limit");
        sink.add("truncated-input", `Address list in "${h.name}" truncated at ${LIMITS.MAX_ADDRESSES_PER_FIELD} entries.`, h.index);
        return out;
      }
      const rawAddr = a.address ?? "";
      if (rawAddr.length > LIMITS.MAX_FIELD_CHARS || (a.name?.length ?? 0) > LIMITS.MAX_FIELD_CHARS) sink.limits.add("address-value-limit");
      const displayName = a.name && a.name.length > 0 ? bound(a.name) : null;
      let address: string | null = null;
      let localPart: string | null = null;
      let domain: string | null = null;
      if (rawAddr.length > 0) {
        address = bound(rawAddr);
        const parts = split(rawAddr);
        if (parts) { localPart = bound(parts.localPart); domain = bound(parts.domain); }
        else sink.add("unparseable-address", `Address in "${h.name}" is not a valid addr-spec: ${excerpt(rawAddr, 60)}`, h.index);
      } else if (!allowEmptyAddress) {
        sink.add("unparseable-address", `No address found for an entry in "${h.name}".`, h.index);
      }
      out.push({ displayName, address, localPart, domain, sourceHeaderIndex: h.index });
    }
  }
  return out;
}
