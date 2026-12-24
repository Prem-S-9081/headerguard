import { isIPv4, isIPv6 } from "../routing/ip-address";
import { LIMITS } from "../limits";
import type {
  ExchangeAnalysis,
  ExchangeEntry,
  Interpretation,
  ParsedEmail,
  RawHeader,
} from "../schemas";
import {
  incompleteHeader,
  exchangeCompoundValue,
  unknownTrust,
} from "../shared/header-syntax";

const UNKNOWN: Interpretation = {
  status: "unknown",
};

const HEADERS = {
  forefront: "x-forefront-antispam-report",
  antispam: "x-microsoft-antispam",
  scl: "x-ms-exchange-organization-scl",
  pcl: "x-ms-exchange-organization-pcl",
  networkMessageId:
    "x-ms-exchange-organization-network-message-id",
  authAs: "x-ms-exchange-organization-authas",
  authSource: "x-ms-exchange-organization-authsource",
} as const;

// Candidate names are recognized as opaque metadata, not verified vendor provenance.
const EXTRA_HEADERS = new Set([
  "x-microsoft-antispam-mailbox-delivery", "x-ms-exchange-atpmessageproperties",
  "x-forefront-antispam-report-untrusted", "x-forefront-antispam-reportuntrusted", "x-microsoft-antispam-untrusted",
  "x-ms-exchange-transport-endtoendlatency", "x-ms-exchange-organization-bulkcategory",
  "x-ms-exchange-organization-messagedirectionality", "x-ms-exchange-crosstenant-id",
  "x-ms-exchange-crosstenant-authas", "x-ms-exchange-crosstenant-authsource",
  "x-ms-exchange-skiplistedinternetsender", "x-ms-exchange-externaloriginalinternetsender",
  "x-ms-exchange-organization-bypassfocusedinbox", "x-ms-exchange-organization-safetytip",
  "x-ms-office365-filtering-correlation-id", "x-ms-traffictypediagnostic",
  "x-ms-exchange-organization-spamdiagnosticmetadata", "x-ms-exchange-organization-safelinksversion",
  "x-exchange-antispam-report-cfa-test", "x-microsoft-antispam-message-info", "x-exchange-antispam",
  "x-ms-exchange-enablefirstcontactsafetytip",
  "x-customspam", "x-ms-exchange-organization-ruleid",
]);
const ENHANCED_SOURCE = "https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/enhanced-filtering-for-connectors";
const SUPPORTED_HEADERS = new Set<string>(
  [...Object.values(HEADERS), ...EXTRA_HEADERS],
);

const SOURCE = "https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo";
const SCL_SOURCE = "https://learn.microsoft.com/en-us/defender-office-365/anti-spam-spam-confidence-level-scl-about";
const codes = new Map<string, string>([
  ["SFV:NSPM", "Filter reported nonspam."],
  ["SFV:SPM", "Filter reported spam."],
  ["SFV:BLK", "User block list matched."],
  ["SFV:SFE", "User safe sender list matched."],
  ["SFV:SKA", "Policy allow list matched."],
  ["SFV:SKB", "Policy block list matched."],
  ["SFV:SKI", "Connection IP allow list matched."],
  ["SFV:SKN", "Transport rule bypass reported."],
  ["SFV:SKQ", "Quarantine release reported."],
  ["SFV:SKS", "Prior spam marking honored."],
  ["IPV:CAL", "Reported connection allow-list bypass."],
  ["IPV:NLI", "Reported IP absent from reputation lists."],
  ["CAT:NONE", "No spam category reported in documented troubleshooting examples; not proof of safety."],
  ["CAT:AMP", "Reported threat policy category: anti-malware."],
  ["CAT:BIMP", "Reported threat policy category: brand impersonation."],
  ["CAT:BULK", "Reported threat policy category: bulk mail."],
  ["CAT:DIMP", "Reported threat policy category: domain impersonation."],
  ["CAT:FTBP", "Reported threat policy category: common attachment filtering."],
  ["CAT:GIMP", "Reported threat policy category: mailbox intelligence impersonation."],
  ["CAT:HPHSH", "Reported threat policy category: high confidence phishing."],
  ["CAT:HPHISH", "Reported threat policy category: high confidence phishing."],
  ["CAT:INTOS", "Reported threat policy category: intra-organization phishing."],
  ["CAT:MALW", "Reported threat policy category: malware."],
  ["CAT:OSPM", "Reported threat policy category: outbound spam."],
  ["CAT:PHSH", "Reported threat policy category: phishing."],
  ["CAT:SAP", "Reported threat policy category: Safe Attachments."],
  ["CAT:SPOOF", "Reported threat policy category: spoofing."],
  ["CAT:UIMP", "Reported threat policy category: user impersonation."],
  ["SFTY:9.19", "Reported domain impersonation safety indicator."],
  ["SFTY:9.20", "Reported user impersonation safety indicator."],
  ["SFTY:9.25", "Reported first contact safety tip; not proof of phishing."],
  ["CAT:SPM", "Spam category reported."],
  ["CAT:HSPM", "High confidence spam category reported."],
  ["DIR:INB", "Inbound direction reported."],
  ["DIR:OUT", "Outbound direction reported."],
  ["DIR:INT", "Internal direction reported."],
  ["SRV:BULK", "Bulk classification reported."],
]);
function interpret(key: string, value: string): Interpretation {
  const v = value.trim();
  if (key === "SCL" && /^(?:-1|[0-9])$/.test(v)) {
    return { status: "documented", source: SCL_SOURCE,
      meaning: `Reported spam confidence level ${v}; does not establish the cloud filtering verdict or action.` };
  }
  if (key === "BCL" && /^[0-9]$/.test(v)) {
    return { status: "documented", source: SOURCE,
      meaning: `Reported bulk complaint level ${v}; higher levels indicate greater complaint likelihood.` };
  }
  const metadata: Record<string, string> = {
    CIP: "Reported connecting IP address; not independently verified.",
    CTRY: "Reported country code derived from connecting IP; not verified.",
    H: "Reported SMTP greeting; hostname ownership not verified.",
    LANG: "Reported message language code; not independently verified.",
    PTR: "Reported reverse DNS name; no DNS lookup performed.",
  };
  const hostname = /^(?=.{1,253}\.?$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$/i;
  const valid = key === "CIP" ? isIPv4(v) || isIPv6(v)
    : key === "CTRY" ? /^[A-Z]{2}$/.test(v)
    : key === "LANG" ? /^[a-z]{2,3}(?:_[A-Z]{2})?$/.test(v)
    : key === "H" || key === "PTR" ? hostname.test(v) : false;
  if (valid && metadata[key]) return { status: "documented", source: SOURCE, meaning: metadata[key] };
  const meaning = codes.get(`${key}:${v}`);
  return meaning ? { status: "documented", meaning, source: key === "CAT" && v === "NONE" ? "https://learn.microsoft.com/en-us/defender-office-365/anti-spam-policies-troubleshooting" : SOURCE } : UNKNOWN;
}

function signalKind(
  key: string,
): ExchangeEntry["signalKind"] {
  switch (key) {
    case "SCL":
    case "BCL":
    case "SFV":
    case "SRV":
      return "spam";

    case "SFTY":
    case "PCL":
      return "phishing";

    case "AUTHAS":
    case "AUTHSOURCE":
      return "authentication";

    case "NETWORKMESSAGEID":
      return "routing";

    default:
      return "other";
  }
}

function makeEntry(
  header: RawHeader,
  key: string | null,
  value: string,
  incomplete: boolean,
): ExchangeEntry {
  return {
    headerName: header.name,
    headerIndex: header.index,
    key,
    rawValue: value,
    signalKind: signalKind(key ?? ""),
    interpretation:
      incomplete || key === null
        ? UNKNOWN
        : interpret(key, value),
  };
}

export function analyzeExchange(
  email: ParsedEmail,
  onLimit: () => void = () => {},
  onUncertainty: () => void = () => {},
): ExchangeAnalysis {
  const result: ExchangeAnalysis = {
    present: false,
    trust: unknownTrust(),
    entries: [],
    scl: null,
    pcl: null,
    networkMessageId: null,
    authAs: null,
    authSource: null,
    notes: [
      "Microsoft-specific headers are reported assertions, not independently verified platform evidence.",
      "Undocumented values remain unknown.",
    ],
  };

  const addNote = (message: string): void => {
    if (
      result.notes.length < 49 &&
      !result.notes.includes(message)
    ) {
      result.notes.push(message);
    }
  };

  // Bounded priority buckets preserve original order among retained entries.
  const buckets: { entry: ExchangeEntry; order: number }[][] = [[], [], [], [], []];
  let count = 0;
  let order = 0;
  const add = (entry: ExchangeEntry): void => {
    const name = entry.headerName.toLowerCase();
    const priority = Object.values(HEADERS).some(n => n === name && n !== HEADERS.forefront && n !== HEADERS.antispam) ? 0
      : entry.key && ["SCL", "BCL", "CAT", "SFV", "SFTY", "IPV", "DIR", "SRV"].includes(entry.key) && !EXTRA_HEADERS.has(name) ? 1
      : entry.interpretation.status === "documented" ? 2 : entry.key ? 3 : 4;
    const item = { entry, order: order++ };
    if (count === LIMITS.MAX_HEADER_COUNT) {
      onLimit();
      addNote("Exchange entry limit reached.");
      for (let i = buckets.length - 1; i > priority; i--) {
        if (buckets[i]!.length) { buckets[i]!.pop(); count--; break; }
      }
    }
    if (count < LIMITS.MAX_HEADER_COUNT) { buckets[priority]!.push(item); count++; }
  };

  const singletonFields = [
    ["scl", HEADERS.scl, "SCL"],
    ["pcl", HEADERS.pcl, "PCL"],
    [
      "networkMessageId",
      HEADERS.networkMessageId,
      "NETWORKMESSAGEID",
    ],
    ["authAs", HEADERS.authAs, "AUTHAS"],
    ["authSource", HEADERS.authSource, "AUTHSOURCE"],
  ] as const;

  const headers = email.headers.filter(
    (header) =>
      SUPPORTED_HEADERS.has(header.normalizedName),
  );

  result.present = headers.length > 0;

  for (const header of headers) {
    const incomplete = incompleteHeader(
      email,
      header,
    );

    if (incomplete) {
      add(
        makeEntry(
          header,
          null,
          header.rawValue,
          true,
        ),
      );

      addNote(
        `Header ${header.index}: potentially incomplete Exchange evidence.`,
      );

      continue;
    }

    if (EXTRA_HEADERS.has(header.normalizedName)) {
      const entry = makeEntry(header, null, header.rawValue, false);
      if (header.unfoldedValue.trim() && header.normalizedName === "x-ms-exchange-skiplistedinternetsender") {
        entry.interpretation = { status: "documented", source: ENHANCED_SOURCE,
          meaning: "Reported enhanced filtering source information for reporting; source identity is not verified." };
      } else if (header.unfoldedValue.trim() && header.normalizedName === "x-ms-exchange-externaloriginalinternetsender") {
        entry.interpretation = { status: "documented", source: ENHANCED_SOURCE,
          meaning: "Reported original source information after enhanced filtering; source identity is not verified." };
      }
      const value = header.unfoldedValue.trim();
      if (header.normalizedName === "x-customspam" && /^[\x20-\x7e]{1,256}$/.test(value)) {
        entry.interpretation = { status: "documented", source: SOURCE, meaning: "Reported advanced spam filter setting match; specific option not interpreted." };
      }
      if (header.normalizedName === "x-ms-exchange-enablefirstcontactsafetytip" && value === "Enable") {
        entry.interpretation = { status: "documented", source: "https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-policies-about", meaning: "Reported request to enable first contact safety tip; display is not verified." };
      }
      // Recognize observed formats only; do not infer tenant ownership or measured latency.
      if (header.normalizedName === "x-ms-exchange-crosstenant-id" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)) {
        entry.key = "TENANTID";
      }
      if (header.normalizedName === "x-ms-exchange-transport-endtoendlatency" && /^\d{2}:[0-5]\d:[0-5]\d(?:\.\d{1,7})?$/.test(value)) {
        entry.key = "ENDTOENDLATENCY";
      }
      // Preserve the original entry, then extract syntax-only metadata.
      add(entry);
      if (header.normalizedName === "x-microsoft-antispam-mailbox-delivery") {
        const compound = exchangeCompoundValue(header);
        const parts = compound?.split(";").map(p => p.trim()).filter(Boolean) ?? [];
        const tags = parts.map(p => /^([A-Za-z][A-Za-z0-9]{0,63}):([^;]*)$/.exec(p));
        if (tags.length && tags.every(t => t !== null)) {
          for (const tag of tags) {
            if (tag) add(makeEntry(header, `MAILBOX:${tag[1]}`, tag[2] ?? "", true));
          }
        }
      } else if (header.normalizedName === "x-ms-exchange-atpmessageproperties" && /^[A-Za-z0-9]{1,32}(?:\|[A-Za-z0-9]{1,32})*$/.test(value)) {
        for (const token of value.split("|")) add(makeEntry(header, "ATP_PROPERTY", token, true));
      } else if (header.normalizedName === "x-ms-exchange-organization-bypassfocusedinbox" && value) {
        add(makeEntry(header, "FOCUSED_INBOX_BYPASS", value, true));
      }
      continue;
    }

    const singleton = singletonFields.find(
      ([, name]) =>
        name === header.normalizedName,
    );

    if (singleton) {
      add(
        makeEntry(
          header,
          singleton[2],
          header.rawValue,
          false,
        ),
      );

      continue;
    }

    // Only documented semicolon-separated fields; preserve unknown segments.
    const compound = exchangeCompoundValue(header);
    if (compound === null) { onUncertainty(); add(makeEntry(header, null, header.rawValue, true)); continue; }
    const parts = compound.split(";").map(p => p.trim()).filter(Boolean);
    const parsed = parts.map(part => ({ part, match: /^([A-Z][A-Z0-9]{0,63}):([^;]*)$/.exec(part) }));
    const counts = new Map<string, number>();
    for (const { match } of parsed) {
      const key = match?.[1];
      if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    if (!parsed.length || parsed.some(p => !p.match)) {
      onUncertainty();
      addNote(`Header ${header.index}: malformed compound Exchange evidence.`);
      add(makeEntry(header, null, header.rawValue, true));
      continue;
    }
    for (const { part, match } of parsed) {
      const key = match?.[1] ?? null;
      const value = match?.[2] ?? part;
      const allowed = header.normalizedName === HEADERS.antispam
        ? key === "BCL" : key !== "BCL";
      add(makeEntry(header, key, value, !allowed || !key || counts.get(key) !== 1));
      if (key && (counts.get(key) ?? 0) > 1) { onUncertainty(); addNote(`Header ${header.index}: duplicate Exchange tag ${key}.`); }
    }
  }

  result.entries = buckets.flat().sort((a, b) => a.order - b.order).map(item => item.entry);

  for (const [field, name, key] of singletonFields) {
    const matching = headers.filter(
      (header) => header.normalizedName === name,
    );

    const header = matching[0];

    if (
      matching.length === 1 &&
      header &&
      !incompleteHeader(email, header)
    ) {
      result[field] = result.entries.find(entry => entry.headerIndex === header.index && entry.key === key) ?? null;
    } else if (matching.length > 1) {
      addNote(
        `Duplicate ${name} headers prevent an unambiguous interpretation.`,
      );
    }
  }

  if (!result.present) {
    addNote(
      "No supported Microsoft Exchange headers observed.",
    );
  }

  return result;
}