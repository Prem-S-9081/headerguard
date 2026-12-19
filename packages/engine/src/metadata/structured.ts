import { domain, scan } from "../shared/header-syntax";
import { isIPv4, isIPv6 } from "../routing/ip-address";

/** Conservative syntax extraction, not verification or full RFC grammar. */
export function metadataFields(name: string, value: string): Record<string, string> {
  if (["x-originating-ip", "x-client-ip", "x-sender-ip"].includes(name)) {
    const ip = value.replace(/^\[([^\]]+)\]$/, "$1").replace(/^IPv6:/i, "");
    return isIPv4(ip) || isIPv6(ip) ? { ip } : {};
  }
  if (name === "x-originating-host" || name === "x-helo") {
    const host = domain(value, false);
    if (host && !isIPv4(host)) return { reportedHost: host };
    const ip = value.replace(/^\[([^\]]+)\]$/, "$1").replace(/^IPv6:/i, "");
    return isIPv4(ip) || isIPv6(ip) ? { ip } : {};
  }
  // Free-form client and descriptive text is not a product or identity assertion.
  if (name === "x-mailer" || name === "user-agent") return { reportedClientText: value };
  if (name === "thread-topic") return { reportedThreadTopic: value };
  if (name === "content-description") return { reportedDescription: value };
  if (name === "thread-index") {
    // Recognize canonical base64 syntax only; do not decode proprietary fields.
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$/.test(value) || !value) return {};
    return { reportedIndexEncoding: "base64" };
  }
  if (["message-id", "content-id"].includes(name)) {
    return /^<[^<>\s@]+@[^<>\s@]+>$/.test(value) ? { identifier: value } : {};
  }
  if (["references", "in-reply-to"].includes(name)) {
    const ids = value.split(/[ \t]+/);
    return ids.length <= 100 && ids.every(id => /^<[^<>\s@]+@[^<>\s@]+>$/.test(id))
      ? { identifierCount: String(ids.length), firstIdentifier: ids[0]!, lastIdentifier: ids[ids.length - 1]! } : {};
  }
  if (name === "list-id") {
    const match = /^(?:[^<>]*[ \t])?<([A-Za-z0-9._-]+)>$/.exec(value);
    return match?.[1] ? { listIdentifier: match[1] } : {};
  }
  if (name === "auto-submitted") {
    const match = /^(no|auto-generated|auto-replied)$/i.exec(value);
    return match?.[1] ? { reportedSubmission: match[1].toLowerCase() } : {};
  }
  if (name === "original-recipient" || name === "final-recipient") {
    const match = /^rfc822;[ \t]*([^<>\s@;]+@[^<>\s@;]+)$/i.exec(value);
    return match?.[1] ? { addressType: "rfc822", reportedRecipient: match[1] } : {};
  }
  if (name === "return-receipt-to" || name === "disposition-notification-to") {
    const match = /^(?:<([^<>\s@,;]+@[^<>\s@,;]+)>|([^<>\s@,;]+@[^<>\s@,;]+))$/.exec(value);
    const mailbox = match?.[1] ?? match?.[2];
    return mailbox ? { reportedNotificationMailbox: mailbox } : {};
  }
  if (name === "content-language") {
    const tags = value.split(",").map(tag => tag.trim());
    return tags.length <= 32 && tags.every(tag => /^[a-z]{1,8}(?:-[a-z0-9]{1,8})*$/i.test(tag))
      ? { reportedLanguages: tags.join(", ") } : {};
  }
  if (["delivered-to", "envelope-to", "x-envelope-to", "x-envelope-from", "x-original-to"].includes(name)) {
    const match = /^(?:<([^<>\s@,;]+@[^<>\s@,;]+)>|([^<>\s@,;]+@[^<>\s@,;]+))$/.exec(value);
    const mailbox = match?.[1] ?? match?.[2];
    return mailbox ? { reportedMailbox: mailbox } : {};
  }
  if (["list-help", "list-post", "list-owner", "list-archive", "list-subscribe", "list-unsubscribe"].includes(name)) {
    if (name === "list-post" && value === "NO") return { reportedPosting: "disabled" };
    const targets = value.split(/>[ \t]*,[ \t]*</).map((part, i, all) => (i ? "<" : "") + part + (i < all.length - 1 ? ">" : ""));
    if (targets.length > 32 || !targets.every(target => /^<[a-z][a-z0-9+.-]*:[^<>\s]+>$/i.test(target))) return {};
    return { targetCount: String(targets.length), reportedSchemes: [...new Set(targets.map(target => target.slice(1, target.indexOf(":")).toLowerCase()))].join(", ") };
  }
  if (name === "precedence") {
    return /^[a-z0-9-]+$/i.test(value) ? { reportedPrecedence: value.toLowerCase() } : {};
  }
  if (name === "return-path") {
    if (value === "<>") return { reportedReversePath: "null" };
    const match = /^<([^<>\s@,;]+@[^<>\s@,;]+)>$/.exec(value);
    return match?.[1] && domain(match[1]) ? { reportedReversePath: match[1] } : {};
  }
  if (name === "mime-version") return /^\d{1,8}\.\d{1,8}$/.test(value) ? { version: value } : {};
  if (name === "content-type" || name === "content-disposition") {
    const token = "[A-Za-z0-9!#$%&'*+.^_`|~-]+";
    const pattern = new RegExp(`^(${token}${name === "content-type" ? `/${token}` : ""})(?:[ \\t]*;|[ \\t]*$)`);
    const match = pattern.exec(value);
    if (!match?.[1]) return {};
    const fields: Record<string, string> = { [name === "content-type" ? "mediaType" : "disposition"]: match[1].toLowerCase() };
    const parsed = scan(value);
    if (parsed.malformed || parsed.parts.length > 33) return fields;
    const parameters = new Map<string, string>();
    const parameterPattern = new RegExp(`^(${token})[ \t]*=[ \t]*(${token}|"[^"\\\\]*")$`);
    for (const part of parsed.parts.slice(1)) {
      const parameter = parameterPattern.exec(part);
      if (!parameter?.[1] || !parameter[2]) return fields;
      const key = parameter[1].toLowerCase();
      if (parameters.has(key)) return fields;
      parameters.set(key, parameter[2].replace(/^"|"$/g, ""));
    }
    if (name === "content-type") {
      const charset = parameters.get("charset");
      if (charset && /^[a-z0-9._-]{1,80}$/i.test(charset)) fields.reportedCharset = charset.toLowerCase();
    }
    if (name === "content-type" && fields.mediaType?.startsWith("multipart/")) {
      const boundary = parameters.get("boundary");
      if (boundary && /^[A-Za-z0-9'()+_,.\/:=? -]{1,70}$/.test(boundary) && !boundary.endsWith(" ")) {
        fields.reportedBoundaryPresent = "yes";
      }
    }
    if (name === "content-disposition" && parameters.get("filename")) {
      fields.reportedFilenamePresent = "yes";
    }
    // Do not expose filenames or boundary values as actionable paths or content.
    return fields;
  }
  if (name === "content-transfer-encoding") return /^[a-z0-9-]+$/i.test(value) ? { encoding: value.toLowerCase() } : {};
  if (name === "list-unsubscribe-post" && value === "List-Unsubscribe=One-Click") return { reportedMethod: "one-click" };
  return {};
}
