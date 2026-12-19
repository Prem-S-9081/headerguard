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
    | "display-name-mismatch"
    | "display-local-part-mismatch";

  evidence: EvidenceRef[];
}

export interface IdentityAnalysis {
  signals: IdentitySignal[];
  limitations: string[];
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
    address.sourceHeaderIndex !== header.index ||
    incompleteHeader(email, header) ||
    !domain(address.address)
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

  const replyTo = singleIdentity(
    email,
    "reply-to",
    email.replyTo,
  );

  const returnPath = singleIdentity(
    email,
    "return-path",
    email.returnPath,
  );

  const fromDomain = domain(
    from?.address ?? null,
  );

  const compare = (
    other: EmailAddress | null,
    kind: IdentitySignal["kind"],
  ): void => {
    const otherDomain = domain(
      other?.address ?? null,
    );

    if (
      from &&
      other &&
      fromDomain &&
      otherDomain &&
      fromDomain !== otherDomain
    ) {
      signals.push({
        kind,
        evidence: references(email, [
          from.sourceHeaderIndex,
          other.sourceHeaderIndex,
        ]),
      });
    }
  };

  compare(
    replyTo,
    "reply-to-domain-mismatch",
  );

  compare(
    returnPath,
    "return-path-domain-mismatch",
  );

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

  // Only compare explicit mailbox-like display names.
  // Human names and brand names are not ownership proof.
  if (
    from?.displayName &&
    fromDomain &&
    from.displayName.includes("@")
  ) {
    const displayDomain = domain(
      from.displayName.trim(),
    );

    if (
      displayDomain &&
      displayDomain !== fromDomain
    ) {
      signals.push({
        kind: "display-name-mismatch",
        evidence: references(email, [
          from.sourceHeaderIndex,
        ]),
      });
    }
  }

  // Compare simple explicit mailboxes only; ignore case-only local differences.
  if (from?.address && from.displayName && fromDomain) {
    const display = from.displayName.trim();
    const actual = from.address;
    if (/^[^<>@]+@[^<>@]+$/.test(display) && /^[^<>@]+@[^<>@]+$/.test(actual) &&
        domain(display) === fromDomain &&
        display.split("@")[0]!.toLowerCase() !== actual.split("@")[0]!.toLowerCase()) {
      signals.push({ kind: "display-local-part-mismatch",
        evidence: references(email, [from.sourceHeaderIndex]) });
    }
  }

  // Compare reported identities, not organizational alignment.
  if (from && fromDomain) {
    const seen = new Set<number>();
    for (const assertion of authentication.slice(0, LIMITS.MAX_AUTH_FINDINGS)) {
      if (assertion.reportedBy?.sourceHeader !== "authentication-results") continue;
      const header = email.headers.find(h => h.index === assertion.reportedBy?.headerIndex);
      if (!header || header.normalizedName !== "authentication-results" || seen.has(header.index) || incompleteHeader(email, header) ||
          !assertion.evidence.some(ref => ref.headerIndex === header.index &&
            ref.headerName === header.name && ref.rawValue === header.rawValue)) continue;
      const candidate = assertion.mechanism === "spf" ? assertion.identities.mailFromDomain :
        assertion.mechanism === "dkim" ? assertion.identities.signingDomain :
        assertion.mechanism === "dmarc" ? assertion.identities.headerFromDomain : null;
      const reported = domain(candidate, false);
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