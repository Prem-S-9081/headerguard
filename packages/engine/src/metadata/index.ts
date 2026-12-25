import { metadataFields } from "./structured";
import { LIMITS } from "../limits";
import type { ParsedEmail, EvidenceRef } from "../schemas";
import { evidence, incompleteHeader, unknownTrust } from "../shared/header-syntax";

const groups = {
  infrastructure: ["x-originating-ip", "x-client-ip", "x-sender-ip", "x-originating-host", "x-helo", "x-mailer", "user-agent"],
  threading: ["message-id", "in-reply-to", "references", "thread-index", "thread-topic"],
  list: ["list-id", "list-help", "list-post", "list-owner", "list-archive", "list-subscribe", "list-unsubscribe", "list-unsubscribe-post", "precedence", "auto-submitted"],
  mime: ["mime-version", "content-type", "content-transfer-encoding", "content-disposition", "content-id", "content-description", "content-language"],
  delivery: ["delivered-to", "envelope-to", "x-envelope-to", "x-envelope-from", "x-original-to", "original-recipient", "final-recipient", "return-receipt-to", "disposition-notification-to", "received", "return-path"],
} as const;
export type MetadataCategory = keyof typeof groups;
export const metadataHeaderNames = (): string[] => Object.values(groups).flatMap(names => [...names]);
const registry = new Map<string, MetadataCategory>();
for (const category of Object.keys(groups) as MetadataCategory[]) for (const name of groups[category]) registry.set(name, category);
export const metadataCategory = (name: string): MetadataCategory | undefined => registry.get(name);
export interface MetadataObservation {
  category: MetadataCategory;
  evidence: EvidenceRef;
  trust: ReturnType<typeof unknownTrust>;
  status: "reported" | "opaque";
  value: string | null;
  fields?: Record<string, string>;
}
export function metadataOpaque(parsed: ParsedEmail, header: ParsedEmail["headers"][number]): boolean {
  const value = header.unfoldedValue.trim();
  // eslint-disable-next-line no-control-regex -- Reject unsafe control characters while permitting horizontal tabs.
  return incompleteHeader(parsed, header) || value.length > LIMITS.MAX_FIELD_CHARS || !value || value.includes("=?") || /[\x00-\x08\x0a-\x1f\x7f]/.test(value);
}
export function analyzeMetadata(parsed: ParsedEmail): { observations: MetadataObservation[]; limitations: string[] } {
  const observations: MetadataObservation[] = [];
  let incomplete = parsed.issues.some(i => i.code === "too-many-headers" || i.code === "truncated-input");
  for (const header of parsed.headers) {
    const category = registry.get(header.normalizedName);
    if (!category) continue;
    if (observations.length >= LIMITS.MAX_HEADER_COUNT) { incomplete = true; break; }
    const value = header.unfoldedValue.trim();
    const opaque = metadataOpaque(parsed, header);
    if (opaque) incomplete = true;
    observations.push({ category, evidence: evidence(header), trust: unknownTrust(), status: opaque ? "opaque" : "reported", value: opaque ? null : value, fields: opaque ? {} : metadataFields(header.normalizedName, value) });
  }
  return { observations, limitations: ["Metadata is reported header text only; no URLs, attachments, client identities or infrastructure were independently verified.", ...(incomplete ? ["Some metadata was incomplete or could not be safely extracted."] : [])] };
}
