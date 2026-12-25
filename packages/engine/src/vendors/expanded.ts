import { LIMITS } from "../limits";
import { evidence, unknownTrust } from "../shared/header-syntax";
import type { RawHeader } from "../schemas";
import type { VendorAnalyzer, VendorObservation } from "./index";

export type ExpandedVendor = "ironport-compatible" | "proofpoint-compatible" | "mimecast-compatible" | "barracuda-compatible" | "trendmicro-compatible" | "ovh-compatible" | "spamexperts-compatible" | "cloudmark-compatible" | "fireeye-compatible" | "aws-ses-compatible";
const CISCO = "https://www.cisco.com/c/en/us/support/docs/security/email-security-appliance/118900-technote-esa-00.html";
const AWS = "https://docs.aws.amazon.com/ses/latest/dg/receiving-email-concepts.html";
const AWS_VALUES = "https://docs.aws.amazon.com/ses/latest/dg/receiving-email-notifications-contents.html";
type Kind = "opaque" | "number" | "text" | "filtered" | "amp" | "ses";
type Spec = readonly [string, Kind, string?];
function group(vendor: VendorObservation["vendor"], specs: readonly Spec[]): VendorAnalyzer {
  const byName = new Map(specs.map(s => [s[0], s]));
  return { names: [...byName.keys()], analyze(header: RawHeader): VendorObservation {
    const spec = byName.get(header.normalizedName);
    const out: VendorObservation = { vendor, evidence: evidence(header), trust: unknownTrust(), status: "opaque", fields: {}, source: spec?.[2] ?? null };
    const value = header.unfoldedValue.trim();
    if (!spec || spec[1] === "opaque" || value.length > LIMITS.MAX_FIELD_CHARS || value.includes("=?")) return out;
    // eslint-disable-next-line no-control-regex -- Reject control characters in structured vendor evidence.
    if (!value || /[\x00-\x1f\x7f]/.test(value)) { out.status = "malformed"; return out; }
    switch (spec[1]) {
      case "number": {
        const n = Number(value);
        if (!/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(value) || !Number.isFinite(n)) { out.status = "malformed"; return out; }
        out.fields = { reportedNumber: n }; break;
      }
      case "text": out.fields = { reportedValue: value }; break;
      case "filtered":
        if (!/^(true|false)$/i.test(value)) return out;
        out.fields = { reportedFiltered: value.toLowerCase() }; break;
      case "amp":
        if (!/^(clean|malicious|unscannable)$/i.test(value)) return out;
        out.fields = { reportedVerdict: value.toLowerCase() }; break;
      case "ses":
        if (!/^(PASS|FAIL|GRAY|PROCESSING_FAILED)$/.test(value)) return out;
        out.fields = { reportedVerdict: value, scan: header.normalizedName === "x-ses-spam-verdict" ? "spam" : "virus", meaning: value === "PASS" ? "reported negative scan" : value === "FAIL" ? "reported positive scan" : value === "GRAY" ? "reported inconclusive scan" : "reported scan failure" };
        out.source = AWS_VALUES; break;
    }
    out.status = "parsed"; return out;
  }};
}
const opaque = (names: string): Spec[] => names.split(" ").map(n => [n, "opaque"]);
const text = (names: string): Spec[] => names.split(" ").map(n => [n, "text"]);
const numbers = (names: string): Spec[] => names.split(" ").map(n => [n, "number"]);
export const expandedRegistry: readonly VendorAnalyzer[] = [
  group("ironport-compatible", [["x-ironport-anti-spam-filtered", "filtered", CISCO], ["x-amp-result", "amp", CISCO], ["x-ironport-av", "opaque", CISCO], ["x-ironport-anti-spam-result", "opaque", CISCO], ["x-amp-original-verdict", "opaque", CISCO], ["x-amp-file-uploaded", "opaque", CISCO], ["x-ironport-outbreak-status", "opaque", CISCO], ["x-ironport-outbreak-description", "opaque", CISCO], ...opaque("ironport-data ironport-hdrorder x-ironport-reputation"), ...text("x-ironport-remoteip x-ironport-sendergroup x-ironport-mailflowpolicy")]),
  group("proofpoint-compatible", [...opaque("x-proofpoint-spam-details x-proofpoint-spam-reason"), ...text("x-proofpoint-virus-version x-proofpoint-guid x-proofpoint-orig-guid")]),
  group("mimecast-compatible", [...numbers("x-mimecast-spam-score"), ...opaque("x-mimecast-spam-signature x-mimecast-bulk-signature x-mimecast-impersonation-protect x-mimecast-spam-status"), ...text("x-mimecast-originator")]),
  group("barracuda-compatible", [...numbers("x-barracuda-spam-score x-barracuda-bayes"), ...opaque("x-barracuda-spam-status x-barracuda-spam-report"), ...text("x-barracuda-start-time x-barracuda-url x-barracuda-connect x-barracuda-envelope-from")]),
  group("trendmicro-compatible", [...text("x-tmase-version x-tm-as-product-ver"), ...opaque("x-tm-as-result x-imss-scan-details x-tm-as-user-approved-sender x-tm-as-user-blocked-sender x-tmase-result x-tmase-snap-result x-imss-dkim-white-list x-tm-as-result-xfilter x-tm-as-smtp x-tm-authentication-results x-tm-as-matchedid")]),
  group("ovh-compatible", [...numbers("x-ovh-spam-score"), ...opaque("x-vr-spamcause x-ovh-spam-reason x-ovh-spam-status")]),
  group("spamexperts-compatible", [...opaque("x-spamexperts-class x-spamexperts-evidence x-spamexperts-confidence")]),
  group("cloudmark-compatible", [...opaque("x-cloudmark-score x-cloudmark-analysis x-cloudmark-authority x-cmae-score x-cmae-analysis")]),
  group("fireeye-compatible", opaque("x-fireeye")),
  group("aws-ses-compatible", [["x-ses-spam-verdict", "ses", AWS], ["x-ses-virus-verdict", "ses", AWS], ...opaque("x-ses-outgoing x-ses-receipt x-ses-dkim-signature")]),
  group("unknown", [...numbers("x-spamscore"), ...opaque("x-virus-scan x-virus-scanned x-virus-status x-ip-spam-verdict x-policy x-antiabuse x-scanned-by x-appinfo x-recommended-action x-sbrs x-sea-spam spfcheck x-dkim dkim-filter")]),
];
/** Recognition only; do not claim a vendor or interpret arbitrary extension fields. */
export function unknownSecurityHeader(name: string): boolean {
  return /^x-(?:spam|antispam|anti-spam|virus|malware|amp|proofpoint|mimecast|barracuda|ironport|tmase|tm-as|imss|ovh|spamexperts|cloudmark|cmae|fireeye|ses)(?:-|$)/.test(name);
}
