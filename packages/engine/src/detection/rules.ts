import { ipComparisonKey } from "../routing/ip-address";
import { metadataOpaque } from "../metadata";
import { metadataFields } from "../metadata/structured";
import type { VendorObservation } from "../vendors";
import { LIMITS } from "../limits";
import type {
  AuthenticationFinding,
  EvidenceRef,
  ExchangeAnalysis,
  ParsedEmail,
  RoutingHop,
  SecurityFinding,
} from "../schemas";
import type { AuthenticationDiagnostic } from "../authentication";
import type { IdentityAnalysis } from "../identity";
import {
  evidence,
  incompleteHeader,
  exchangeCompoundValue,
} from "../shared/header-syntax";

export interface DetectionInput {
  parsed: ParsedEmail;
  vendors?: readonly VendorObservation[];
  authentication: AuthenticationFinding[];
  routing: RoutingHop[];
  exchange: ExchangeAnalysis;
  identity: IdentityAnalysis;
  authenticationDiagnostics?: readonly AuthenticationDiagnostic[];
}

type RuleFinding = Omit<SecurityFinding, "id">;

export function detectFindings(
  input: DetectionInput,
  onLimit: () => void = () => {},
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const rank = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

  const headers = new Map(
    input.parsed.headers.map(
      (header) => [header.index, header],
    ),
  );

  function add(finding: RuleFinding): void {


    const refs = new Map<number, EvidenceRef>();

    for (const ref of finding.evidence) {
      const header = headers.get(ref.headerIndex);

      if (
        header &&
        header.name === ref.headerName
      ) {
        refs.set(
          ref.headerIndex,
          evidence(header),
        );
      }

      if (
        refs.size >= LIMITS.MAX_EVIDENCE_PER_FINDING
      ) {
        break;
      }
    }

    if (refs.size === 0) return;

    findings.push({
      ...finding,
      id: `F-${String(
        findings.length + 1,
      ).padStart(3, "0")}`,
      evidence: [...refs.values()],
    });
  }

  // DET-001: correlated authentication failures.
  const failures = input.authentication.filter(
    (finding) =>
      finding.reportedResult === "fail" &&
      finding.mechanism !== "unknown" && finding.mechanism !== "compauth",
  );

  if (failures.length > 0) {
    const trustedFailures = failures.filter(
      (finding) =>
        finding.trust.level === "trusted-boundary",
    );

    add({
      ruleId: "DET-001",
      category: "authentication",
      title: "Reported authentication failure",
      description:
        "One or more authentication mechanisms report failure. Related failures are treated as one correlated indicator.",
      severity:
        trustedFailures.length > 0
          ? "medium"
          : "low",
      confidence:
        trustedFailures.length > 0
          ? "medium"
          : "low",
      evidence: [...trustedFailures, ...failures].flatMap(
        (finding) => finding.evidence,
      ),
      limitations:
        "Reported failures are not independent cryptographic verification. Forwarding and configuration errors may explain failures.",
      recommendedAction:
        "Confirm the receiving-server authentication results and investigate sender configuration.",
      correlationGroup: "authentication",
    });
  }

  // DET-002, DET-003 and DET-008.
  for (const signal of input.identity.signals) {
    switch (signal.kind) {
      case "reply-to-domain-mismatch":
        add({
          ruleId: "DET-002",
          category: "identity",
          title: "Reply-To domain differs from From",
          description:
            "Replies may be directed to a different domain from the visible sender.",
          severity: "medium",
          confidence: "medium",
          evidence: signal.evidence,
          limitations:
            "Different Reply-To domains can be legitimate.",
          recommendedAction:
            "Verify the intended reply destination through an independent channel.",
          correlationGroup: "sender-identity",
        });
        break;

      case "return-path-domain-mismatch":
        add({
          ruleId: "DET-003",
          category: "identity",
          title: "Return-Path domain differs from From",
          description:
            "The reported envelope return domain differs from the visible sender domain.",
          severity: "informational",
          confidence: "medium",
          evidence: signal.evidence,
          limitations:
            "Mailing platforms commonly use different return-path domains. This does not establish DMARC misalignment.",
          recommendedAction:
            "Review the expected sending infrastructure.",
          correlationGroup: "sender-identity",
        });
        break;

      case "authentication-domain-mismatch":
        add({
          ruleId: "DET-003", category: "identity",
          title: "Reported authentication identity differs from From",
          description: "An authentication assertion names a different exact domain.",
          severity: "informational", confidence: "medium", evidence: signal.evidence,
          limitations: "Different exact domains do not establish DMARC misalignment or spoofing; relaxed alignment and reporter trust are not established.",
          recommendedAction: "Review the expected sender infrastructure and trusted receiver results.",
          correlationGroup: "authentication",
        });
        break;
      case "multiple-from-mailboxes":
        add({ ruleId: "DET-003", category: "identity", title: "Multiple From mailboxes",
          description: "A From field contains multiple reported mailbox identities.",
          severity: "informational", confidence: "high", evidence: signal.evidence,
          limitations: "Multiple authors may be legitimate; this does not establish impersonation.",
          recommendedAction: "Review the authors and reported Sender field.", correlationGroup: "sender-identity" });
        break;
      case "conflicting-from":
        add({
          ruleId: "DET-003",
          category: "identity",
          title: "Conflicting From headers",
          description:
            "Multiple From headers contain different reported values.",
          severity: "medium",
          confidence: "high",
          evidence: signal.evidence,
          limitations:
            "Different representations or malformed message construction may explain the conflict.",
          recommendedAction:
            "Inspect the original message and confirm the intended sender.",
          correlationGroup: "sender-identity",
        });
        break;

      case "display-local-part-mismatch":
        add({ ruleId: "DET-024", category: "identity", title: "Display name contains a different mailbox in the same domain",
          description: "The explicit mailbox-like display name and From address have different local parts in the same reported domain.",
          severity: "informational", confidence: "medium", evidence: signal.evidence,
          limitations: "Aliases and shared mailboxes can explain this difference; ownership and intent are unverified.",
          recommendedAction: "Verify the actual sender address independently.", correlationGroup: "sender-identity" });
        break;
      case "display-name-mismatch":
        add({
          ruleId: "DET-008",
          category: "identity",
          title: "Display name contains a different mailbox domain",
          description:
            "A mailbox-like display name refers to a domain different from the From address.",
          severity: "medium",
          confidence: "medium",
          evidence: signal.evidence,
          limitations:
            "Display names are arbitrary text and do not establish ownership or malicious intent.",
          recommendedAction:
            "Verify the actual sender address independently.",
          correlationGroup: "sender-identity",
        });
        break;
    }
  }

  // DET-004: negative transit delays.
  for (const hop of input.routing) {
    if (
      hop.delayMs === null ||
      hop.delayMs >= 0
    ) {
      continue;
    }

    const previous = input.routing.find(
      (candidate) =>
        candidate.hopIndex === hop.hopIndex - 1,
    );

    if (!previous) continue;

    add({
      ruleId: "DET-004",
      category: "routing",
      title: "Inconsistent routing timestamps",
      description:
        "Adjacent reported Received timestamps produce a negative transit delay.",
      severity: "low",
      confidence: "medium",
      evidence: [
        previous.evidence,
        hop.evidence,
      ],
      limitations:
        "Clock skew, malformed timestamps or forged trace headers may explain this observation.",
      recommendedAction:
        "Compare timestamps with trusted mail-server logs.",
      correlationGroup: "routing",
    });
  }

  for (const hop of input.routing) {
    if (!hop.issues.some(issue => issue === "Malformed or incomplete Received trace." ||
        issue === "Missing or unparseable timestamp.")) continue;
    add({ ruleId: "DET-004", category: "routing", title: "Incomplete routing trace",
      description: "A reported Received trace could not be fully interpreted.",
      severity: "informational", confidence: "high", evidence: [hop.evidence],
      limitations: "Malformed or truncated evidence does not establish forgery.",
      recommendedAction: "Review the original trace and receiver logs.", correlationGroup: "routing" });
  }

  // DET-005: malformed or unrecognized assertions.
  const malformed = input.authentication.filter(
    (finding) =>
      finding.reportedResult === "unrecognized",
  );

  const malformedRefs = malformed.flatMap(finding => finding.evidence);
  for (const diagnostic of input.authenticationDiagnostics ?? []) {
    const header = headers.get(diagnostic.headerIndex);
    if (header && /^(authentication-results|received-spf|dkim-signature|arc-authentication-results|arc-seal|arc-message-signature)$/.test(header.normalizedName)) malformedRefs.push(evidence(header));
  }
  if (malformedRefs.length > 0) {
    add({
      ruleId: "DET-005",
      category: "authentication",
      title: "Malformed or unrecognized authentication evidence",
      description:
        "One or more reported authentication verdicts could not be interpreted.",
      severity: "informational",
      confidence: "high",
      evidence: malformedRefs,
      limitations:
        "Unknown results are not authentication failures.",
      recommendedAction:
        "Review the original authentication header syntax.",
      correlationGroup: "authentication",
    });
  }

  // DET-006: conflicting complete singleton values.
  const exchangeNames = new Set([
    "x-ms-exchange-organization-scl",
    "x-ms-exchange-organization-pcl",
    "x-ms-exchange-organization-authas",
    "x-ms-exchange-organization-authsource",
  ]);

  for (const name of exchangeNames) {
    const matching = input.parsed.headers.filter(
      (header) =>
        header.normalizedName === name &&
        !incompleteHeader(input.parsed, header),
    );

    if (
      new Set(
        matching.map(
          (header) => header.unfoldedValue.trim(),
        ),
      ).size < 2
    ) {
      continue;
    }

    add({
      ruleId: "DET-006",
      category: "exchange",
      title: "Conflicting Exchange header values",
      description:
        "A Microsoft-specific header appears with different reported values.",
      severity: "low",
      confidence: "medium",
      evidence: [matching[0]!, matching.find(h => h.unfoldedValue.trim() !== matching[0]!.unfoldedValue.trim())!].map(evidence),
      limitations:
        "Vendor values are not independently verified. Multiple processing stages may explain differences.",
      recommendedAction:
        "Compare the values with trusted Exchange message-trace records.",
      correlationGroup: "exchange",
    });
  }

  // Compare recognized tag names within complete compound headers.
  const first = new Map<string, { value: string; ref: EvidenceRef }>();
  const conflicts = new Set<string>();
  for (const header of input.parsed.headers) {
    if (incompleteHeader(input.parsed, header)) continue;
    const allowed = header.normalizedName === "x-forefront-antispam-report"
      ? new Set(["SCL", "SFV", "CAT", "DIR", "SRV", "SFTY", "IPV"])
      : header.normalizedName === "x-microsoft-antispam" ? new Set(["BCL"]) : null;
    if (!allowed) continue;
    const compound = exchangeCompoundValue(header);
    if (compound === null) continue;
    const parts = compound.split(";").map(p => p.trim()).filter(Boolean);
    const tags = parts.map(p => /^([A-Z][A-Z0-9]{0,63}):([^;]*)$/.exec(p));
    if (tags.some(t => !t)) continue;
    for (const tag of tags) {
      const key = tag?.[1] ?? "";
      const value = tag?.[2]?.trim() ?? "";
      if (!allowed.has(key) || !value) continue;
      const group = `${header.normalizedName}:${key}`;
      const prior = first.get(group);
      if (!prior) first.set(group, { value, ref: evidence(header) });
      else if (prior.value !== value && !conflicts.has(group)) {
        conflicts.add(group);
        add({ ruleId: "DET-006", category: "exchange", title: `Conflicting Exchange tag ${key}`,
          description: "A recognized tag contains different reported values.", severity: "low", confidence: "medium",
          evidence: [prior.ref, evidence(header)], limitations: "Reported values may reflect different processing stages; no independent verification was performed.",
          recommendedAction: "Review trusted Exchange message traces.", correlationGroup: "exchange" });
      }
    }
  }

  // Compare standalone and compound SCL without assuming processing-stage equivalence.
  const compoundScl = first.get("x-forefront-antispam-report:SCL");
  if (compoundScl && /^(?:-1|[0-9])$/.test(compoundScl.value)) {
    const different = input.parsed.headers.find(h => h.normalizedName === "x-ms-exchange-organization-scl"
      && !incompleteHeader(input.parsed, h) && /^(?:-1|[0-9])$/.test(h.unfoldedValue.trim())
      && h.unfoldedValue.trim() !== compoundScl.value);
    if (different) add({ ruleId: "DET-006", category: "exchange", title: "Different standalone and compound SCL",
      description: "Reported SCL values differ.", severity: "low", confidence: "medium",
      evidence: [compoundScl.ref, evidence(different)], limitations: "Different processing stages may legitimately report different values; provenance is not verified.",
      recommendedAction: "Compare trusted Exchange message traces.", correlationGroup: "exchange" });
  }

  // DET-007: uncertain authentication provenance.
  const uncertain = input.authentication.filter(
    (finding) =>
      finding.reportedBy?.sourceHeader ===
        "authentication-results" &&
      finding.trust.level !== "trusted-boundary",
  );

  if (uncertain.length > 0) {
    add({
      ruleId: "DET-007",
      category: "authentication",
      title: "Authentication reporter trust not established",
      description:
        "The receiving trust boundary for one or more Authentication-Results assertions has not been established.",
      severity: "informational",
      confidence: "high",
      evidence: uncertain.flatMap(
        (finding) => finding.evidence,
      ),
      limitations:
        "Indeterminate trust does not prove header forgery.",
      recommendedAction:
        "Confirm which receiving system generated the authentication assertions.",
      correlationGroup: "authentication",
    });
  }

  // DET-009: explicit reported positive scans, never inferred from numeric scores.
  const positive = (input.vendors ?? []).filter(o => o.status === "parsed" && o.source !== null && (
    (o.vendor === "spamassassin-compatible" && o.fields.verdict === "spam") ||
    (o.vendor === "aws-ses-compatible" && o.fields.reportedVerdict === "FAIL") ||
    (o.vendor === "ironport-compatible" && o.fields.reportedVerdict === "malicious")
  ));
  if (positive.length) add({ ruleId: "DET-009", category: "exchange", title: "Reported positive vendor scan",
    description: "A recognized vendor header reports spam or a positive security scan.", severity: "low", confidence: "low",
    evidence: positive.map(o => o.evidence), limitations: "Header provenance and scan results are not independently verified.",
    recommendedAction: "Compare with trusted gateway records; do not infer a threat from a header alone.", correlationGroup: "exchange" });
  // DET-010: opposite assertions for the same SES scan type, not across scan types.
  for (const scan of ["spam", "virus"]) {
    const observations = (input.vendors ?? []).filter(o => o.vendor === "aws-ses-compatible" && o.status === "parsed" && o.fields.scan === scan);
    const pass = observations.find(o => o.fields.reportedVerdict === "PASS");
    const fail = observations.find(o => o.fields.reportedVerdict === "FAIL");
    if (pass && fail) add({ ruleId: "DET-010", category: "exchange", title: "Conflicting reported vendor scans",
      description: "The same reported scan type has both positive and negative results.", severity: "low", confidence: "low",
      evidence: [pass.evidence, fail.evidence], limitations: "Different processing stages may explain the discrepancy; provenance is unverified.",
      recommendedAction: "Review trusted gateway records.", correlationGroup: "exchange" });
  }
  // DET-011: repeated singleton metadata; no inference of malicious intent.
  for (const name of ["message-id", "mime-version", "content-type", "content-transfer-encoding", "content-disposition", "list-id", "auto-submitted", "list-help", "list-post", "list-owner", "list-archive", "list-subscribe", "list-unsubscribe", "list-unsubscribe-post"]) {
    const matches = input.parsed.headers.filter(h => h.normalizedName === name && !metadataOpaque(input.parsed, h));
    if (matches.length < 2) continue;
    const first = matches[0]!;
    const other = matches.find(h => h.unfoldedValue.trim() !== first.unfoldedValue.trim()) ?? matches[1]!;
    add({ ruleId: "DET-011", category: "input", title: "Repeated singleton metadata header",
      description: "A normally single-valued metadata header occurs more than once.", severity: "informational", confidence: "high",
      evidence: [evidence(first), evidence(other)], limitations: "Malformed construction or intermediate processing may explain repetition; this does not establish manipulation.",
      recommendedAction: "Review the original header block.", correlationGroup: "header-structure" });
  }
  // DET-012: one-click marker without a reported HTTPS unsubscribe target.
  const marker = input.parsed.headers.find(h => h.normalizedName === "list-unsubscribe-post" && !metadataOpaque(input.parsed, h) && h.unfoldedValue.trim() === "List-Unsubscribe=One-Click");
  const unsubscribe = input.parsed.headers.filter(h => h.normalizedName === "list-unsubscribe");
  if (marker && !input.parsed.issues.some(i => i.code === "too-many-headers" || i.code === "truncated-input") && unsubscribe.every(h => !metadataOpaque(input.parsed, h)) && !unsubscribe.some(h => {
    const fields = metadataFields(h.normalizedName, h.unfoldedValue.trim());
    return fields.reportedSchemes?.split(", ").includes("https") && /<https:\/\/[^<>\s]+>/i.test(h.unfoldedValue);
  })) {
    add({ ruleId: "DET-012", category: "input", title: "One-click unsubscribe target not recognized",
      description: "A reported one-click marker has no recognized HTTPS unsubscribe target.", severity: "informational", confidence: "medium",
      evidence: [evidence(marker), ...unsubscribe.map(evidence)], limitations: "Only a conservative syntax subset is recognized; URL safety and DKIM coverage were not verified.",
      recommendedAction: "Review the original list headers without opening untrusted links.", correlationGroup: "header-structure" });
  }
  // DET-013: contradictory explicit SpamAssassin-compatible verdicts.
  const spamReports = (input.vendors ?? []).filter(o => o.vendor === "spamassassin-compatible" && o.status === "parsed" && o.source !== null);
  const spam = spamReports.find(o => o.fields.verdict === "spam");
  const nonspam = spamReports.find(o => o.fields.verdict === "nonspam");
  if (spam && nonspam) add({ ruleId: "DET-013", category: "exchange", title: "Conflicting reported spam verdicts",
    description: "SpamAssassin-compatible headers report opposing spam classifications.", severity: "low", confidence: "low",
    evidence: [spam.evidence, nonspam.evidence], limitations: "Different scanners, configurations or processing stages may explain differences; provenance is unverified.",
    recommendedAction: "Compare trusted gateway records.", correlationGroup: "exchange" });
  // DET-014: explicit Unicode bidi controls in sender or subject display text.
  const bidi = input.parsed.headers.filter(h => ["from", "reply-to", "subject"].includes(h.normalizedName)
    && !incompleteHeader(input.parsed, h) && /[\u202a-\u202e\u2066-\u2069]/u.test(h.decodedValue ?? h.unfoldedValue));
  if (bidi.length) add({ ruleId: "DET-014", category: "input", title: "Bidirectional display controls present",
    description: "Sender or subject text contains Unicode bidirectional formatting controls.", severity: "informational", confidence: "high",
    evidence: bidi.map(evidence), limitations: "Legitimate multilingual text may contain these controls; their presence does not establish deception.",
    recommendedAction: "Inspect the original text and actual mailbox address.", correlationGroup: "header-structure" });
  // DET-015: a message explicitly references its own identifier.
  const messageIds = input.parsed.headers.filter(h => h.normalizedName === "message-id");
  const messageId = messageIds.length === 1 ? messageIds[0] : undefined;
  if (messageId && !metadataOpaque(input.parsed, messageId)) {
    const identifier = metadataFields("message-id", messageId.unfoldedValue.trim()).identifier;
    if (identifier) {
      const selfReferences = input.parsed.headers.filter(h => {
        if (!["references", "in-reply-to"].includes(h.normalizedName) || metadataOpaque(input.parsed, h)) return false;
        const value = h.unfoldedValue.trim();
        return !!metadataFields(h.normalizedName, value).identifierCount && value.split(/[ \t]+/).includes(identifier);
      });
      if (selfReferences.length) add({ ruleId: "DET-015", category: "input", title: "Self-referencing message identifier",
        description: "A threading header includes the message's own reported identifier.", severity: "informational", confidence: "high",
        evidence: [evidence(messageId), ...selfReferences.map(evidence)], limitations: "Identifiers are unverified; malformed threading or message rewriting may explain this observation.",
        recommendedAction: "Compare the original message and thread headers.", correlationGroup: "header-structure" });
    }
  }
  // DET-016: distinct reported originating IPs within the same header name.
  for (const name of ["x-originating-ip", "x-client-ip", "x-sender-ip"]) {
    const candidates = input.parsed.headers.filter(h => h.normalizedName === name && !metadataOpaque(input.parsed, h))
      .map(h => ({ h, ip: metadataFields(name, h.unfoldedValue.trim()).ip }))
      .filter(o => o.ip && /^\d+\.\d+\.\d+\.\d+$/.test(o.ip));
    const first = candidates[0];
    const other = candidates.find(o => o.ip !== first?.ip);
    if (first && other) add({ ruleId: "DET-016", category: "input", title: "Different reported originating IPv4 addresses",
      description: "Repeated instances of the same originating IP header report different IPv4 addresses.", severity: "informational", confidence: "high",
      evidence: [evidence(first.h), evidence(other.h)], limitations: "Different gateways or processing stages may explain these values; IP ownership and provenance are unverified.",
      recommendedAction: "Compare with trusted transport logs.", correlationGroup: "header-structure" });
  }
  // DET-017: compare IPv6 only within the same reported header namespace.
  for (const name of ["x-originating-ip", "x-client-ip", "x-sender-ip"]) {
    const candidates = input.parsed.headers.filter(h => h.normalizedName === name && !metadataOpaque(input.parsed, h))
      .map(h => ({ h, key: ipComparisonKey(metadataFields(name, h.unfoldedValue.trim()).ip ?? "") }))
      .filter(o => o.key?.startsWith("v6:"));
    const first = candidates[0];
    const other = candidates.find(o => o.key !== first?.key);
    if (first && other) add({ ruleId: "DET-017", category: "input", title: "Different reported originating IPv6 addresses",
      description: "Repeated instances of the same originating IP header report different IPv6 addresses.", severity: "informational", confidence: "high",
      evidence: [evidence(first.h), evidence(other.h)], limitations: "Different processing stages may explain these values; provenance and ownership are unverified.",
      recommendedAction: "Compare with trusted transport logs.", correlationGroup: "header-structure" });
  }
  // DET-018: compare normalized hostnames only within the same namespace.
  for (const name of ["x-originating-host", "x-helo"]) {
    const candidates = input.parsed.headers.filter(h => h.normalizedName === name && !metadataOpaque(input.parsed, h))
      .map(h => ({ h, host: metadataFields(name, h.unfoldedValue.trim()).reportedHost }))
      .filter(o => !!o.host);
    const first = candidates[0];
    const other = candidates.find(o => o.host !== first?.host);
    if (first && other) add({ ruleId: "DET-018", category: "input", title: "Different reported originating hostnames",
      description: "Repeated instances of one header report different hostnames.", severity: "informational", confidence: "high",
      evidence: [evidence(first.h), evidence(other.h)], limitations: "Different processing stages may explain these values; no DNS or ownership verification was performed.",
      recommendedAction: "Compare trusted transport logs.", correlationGroup: "header-structure" });
  }
  // DET-019: structural repetition, including identical values; exclude trace and resent fields.
  for (const name of ["from", "sender", "reply-to", "to", "cc", "bcc", "date", "subject", "in-reply-to", "references"]) {
    const matches = input.parsed.headers.filter(h => h.normalizedName === name && !incompleteHeader(input.parsed, h));
    if (matches.length < 2) continue;
    add({ ruleId: "DET-019", category: "input", title: "Repeated singleton message header",
      description: "A normally single-occurrence message header is repeated.", severity: "informational", confidence: "high",
      evidence: matches.slice(0, 2).map(evidence), limitations: "Malformed construction or rewriting may explain repetition; this does not establish spoofing.",
      recommendedAction: "Inspect the original message headers.", correlationGroup: "header-structure" });
  }
  // DET-020: opposing DMARC results from the same reported authserv and From domain.
  const dmarc = new Map<string, AuthenticationFinding>();
  const reportedConflicts = new Set<string>();
  for (const f of input.authentication) {
    const reporter = f.reportedBy;
    const domain = f.identities.headerFromDomain;
    if (f.mechanism !== "dmarc" || reporter?.sourceHeader !== "authentication-results" || !reporter.authservId || !domain ||
      (f.reportedResult !== "pass" && f.reportedResult !== "fail")) continue;
    const key = JSON.stringify([reporter.authservId.toLowerCase(), domain.toLowerCase()]);
    const prior = dmarc.get(key);
    if (!prior) dmarc.set(key, f);
    else if (prior.reportedResult !== f.reportedResult && !reportedConflicts.has(key)) {
      reportedConflicts.add(key);
      add({ ruleId: "DET-020", category: "authentication", title: "Opposing reported DMARC results",
        description: "The same reported authentication service and From domain have both pass and fail assertions.", severity: "informational", confidence: "medium",
        evidence: [...prior.evidence, ...f.evidence], limitations: "Reporter identity and authentication results are not independently verified; processing stages may differ.",
        recommendedAction: "Compare trusted receiver authentication logs.", correlationGroup: "authentication" });
    }
  }
  // DET-021: comparable explicit spam verdicts across recognized vendors.
  const spamVotes = (input.vendors ?? []).filter(o => o.status === "parsed" && o.source !== null).flatMap(o => {
    if (o.vendor === "spamassassin-compatible" && (o.fields.verdict === "spam" || o.fields.verdict === "nonspam"))
      return [{ o, positive: o.fields.verdict === "spam" }];
    if (o.vendor === "aws-ses-compatible" && o.fields.scan === "spam" && (o.fields.reportedVerdict === "PASS" || o.fields.reportedVerdict === "FAIL"))
      return [{ o, positive: o.fields.reportedVerdict === "FAIL" }];
    return [];
  });
  // Index the first vote per vendor and polarity; avoid quadratic pair searches.
  const firstVotes = new Map<string, (typeof spamVotes)[number]>();
  for (const vote of spamVotes) {
    const key = JSON.stringify([vote.o.vendor, vote.positive]);
    if (!firstVotes.has(key)) firstVotes.set(key, vote);
  }
  const distinctVotes = [...firstVotes.values()];
  const crossSpam = distinctVotes.find(a => distinctVotes.some(b => a.o.vendor !== b.o.vendor && a.positive !== b.positive));
  const opposingSpam = crossSpam && distinctVotes.find(b => crossSpam.o.vendor !== b.o.vendor && crossSpam.positive !== b.positive);
  if (crossSpam && opposingSpam) add({ ruleId: "DET-021", category: "exchange", title: "Different vendors report opposing spam verdicts",
    description: "Recognized vendor headers disagree on reported spam classification.", severity: "informational", confidence: "low",
    evidence: [crossSpam.o.evidence, opposingSpam.o.evidence], limitations: "Scanner policies and processing stages may differ; provenance is unverified.",
    recommendedAction: "Compare trusted gateway records.", correlationGroup: "exchange" });
  // DET-022: opposing explicit AMP results, not inconclusive scans.
  const amp = (input.vendors ?? []).filter(o => o.vendor === "ironport-compatible" && o.status === "parsed" && o.source !== null);
  const clean = amp.find(o => o.fields.reportedVerdict === "clean");
  const malicious = amp.find(o => o.fields.reportedVerdict === "malicious");
  if (clean && malicious) add({ ruleId: "DET-022", category: "exchange", title: "Opposing reported AMP verdicts",
    description: "Recognized AMP headers report both clean and malicious results.", severity: "informational", confidence: "low",
    evidence: [clean.evidence, malicious.evidence], limitations: "Results may concern different attachments or processing stages; provenance is unverified.",
    recommendedAction: "Compare trusted gateway records without opening attachments.", correlationGroup: "exchange" });
  // DET-023: invisible spacing controls in display text, not a spoofing verdict.
  const invisible = input.parsed.headers.filter(h => ["from", "reply-to", "subject"].includes(h.normalizedName)
    && !incompleteHeader(input.parsed, h) && /[\u200b\u2060\ufeff]/u.test(h.decodedValue ?? h.unfoldedValue));
  if (invisible.length) add({ ruleId: "DET-023", category: "input", title: "Invisible spacing controls present",
    description: "Sender or subject text contains invisible spacing controls.", severity: "informational", confidence: "high",
    evidence: invisible.map(evidence), limitations: "Legitimate text formatting can contain these characters; their presence does not establish deception.",
    recommendedAction: "Inspect original text and actual mailbox addresses.", correlationGroup: "header-structure" });
  // DET-025: documented positive threat categories, not independent verdicts.
  const threatCategories = new Set(["PHSH", "HPHSH", "HPHISH", "INTOS", "BIMP", "DIMP", "GIMP", "UIMP", "SPOOF", "MALW", "AMP"]);
  const threatRefs = input.exchange.entries.flatMap(entry => {
    const header = headers.get(entry.headerIndex);
    return header && header.normalizedName === "x-forefront-antispam-report" &&
      !incompleteHeader(input.parsed, header) && entry.key === "CAT" &&
      entry.interpretation.status === "documented" && threatCategories.has(entry.rawValue.trim())
      ? [evidence(header)] : [];
  });
  if (threatRefs.length) add({ ruleId: "DET-025", category: "exchange", title: "Reported Exchange threat policy category",
    description: "A recognized Exchange category reports phishing, impersonation, spoofing or malware-related policy classification.",
    severity: "low", confidence: "low", evidence: threatRefs,
    limitations: "Reported policy categories are not independently verified threat verdicts. Other categories do not establish absence of phishing or malware.",
    recommendedAction: "Compare trusted gateway records.", correlationGroup: "exchange" });
  // DET-026: compare SPF assertions only for the same reported service and envelope domain.
  const spfVotes = new Map<string, AuthenticationFinding>();
  const spfConflicts = new Set<string>();
  for (const f of input.authentication) {
    const reporter = f.reportedBy;
    const domain = f.identities.mailFromDomain;
    if (f.mechanism !== "spf" || reporter?.sourceHeader !== "authentication-results" || !reporter.authservId || !domain ||
      (f.reportedResult !== "pass" && f.reportedResult !== "fail")) continue;
    const key = JSON.stringify([reporter.authservId.toLowerCase(), domain.toLowerCase()]);
    const prior = spfVotes.get(key);
    if (!prior) spfVotes.set(key, f);
    else if (prior.reportedResult !== f.reportedResult && !spfConflicts.has(key)) {
      spfConflicts.add(key);
      add({ ruleId: "DET-026", category: "authentication", title: "Opposing reported SPF results",
        description: "The same reported authentication service and envelope domain have both pass and fail assertions.",
        severity: "informational", confidence: "medium", evidence: [...prior.evidence, ...f.evidence],
        limitations: "Different sending IPs or processing stages may explain the results; reporter identity and SPF are not independently verified.",
        recommendedAction: "Compare trusted receiver authentication logs.", correlationGroup: "authentication" });
    }
  }
  // DET-027: compare explicit DKIM assertions only when a signature prefix is reported.
  const dkimVotes = new Map<string, AuthenticationFinding>();
  const dkimConflicts = new Set<string>();
  for (const f of input.authentication) {
    const reporter = f.reportedBy;
    const { signingDomain, signingSelector } = f.identities;
    const prefix = f.properties["header.b"];
    if (f.mechanism !== "dkim" || reporter?.sourceHeader !== "authentication-results" || !reporter.authservId ||
      !signingDomain || !signingSelector || !prefix || !/^[A-Za-z0-9+/]{8,}={0,2}$/.test(prefix) ||
      (f.reportedResult !== "pass" && f.reportedResult !== "fail")) continue;
    const key = JSON.stringify([reporter.authservId.toLowerCase(), signingDomain.toLowerCase(), signingSelector.toLowerCase(), prefix]);
    const prior = dkimVotes.get(key);
    if (!prior) dkimVotes.set(key, f);
    else if (prior.reportedResult !== f.reportedResult && !dkimConflicts.has(key)) {
      dkimConflicts.add(key);
      add({ ruleId: "DET-027", category: "authentication", title: "Opposing reported DKIM results",
        description: "One reported service gives opposing results for matching signing domain, selector and signature prefix.",
        severity: "informational", confidence: "low", evidence: [...prior.evidence, ...f.evidence],
        limitations: "Signature prefixes may collide; processing stages may differ. No signature or reporter verification was performed.",
        recommendedAction: "Compare trusted receiver authentication logs.", correlationGroup: "authentication" });
    }
  }
  // DET-028: explicit opposing malware classifications across supported scanners.
  const sesVirus = (input.vendors ?? []).filter(o => o.vendor === "aws-ses-compatible" && o.status === "parsed" && o.source !== null && o.fields.scan === "virus");
  const virusPass = sesVirus.find(o => o.fields.reportedVerdict === "PASS");
  const virusFail = sesVirus.find(o => o.fields.reportedVerdict === "FAIL");
  const virusConflict = virusPass && malicious ? [virusPass, malicious] : virusFail && clean ? [virusFail, clean] : null;
  if (virusConflict) add({ ruleId: "DET-028", category: "exchange", title: "Different scanners report opposing malware results",
    description: "Recognized virus and attachment malware scan assertions differ.", severity: "informational", confidence: "low",
    evidence: virusConflict.map(o => o.evidence), limitations: "Scan scope, attachments, policies and processing stages may differ; this is not proof of a contradiction or malware.",
    recommendedAction: "Compare trusted gateway records without opening attachments.", correlationGroup: "exchange" });
  // DET-029: surface IDN representations without claiming a confusable match.
  const idnRefs = new Map<number, EvidenceRef>();
  for (const address of [...input.parsed.from, ...input.parsed.replyTo, ...input.parsed.returnPath]) {
    const header = headers.get(address.sourceHeaderIndex);
    const host = address.domain;
    if (!header || !host || !address.address || address.address.length >= LIMITS.MAX_FIELD_CHARS ||
        host.length > 253 || incompleteHeader(input.parsed, header) ||
        !["from", "reply-to", "return-path"].includes(header.normalizedName) ||
        !host.split(".").every(label => /^[\p{L}\p{M}\p{N}-]+$/u.test(label))) continue;
    // eslint-disable-next-line no-control-regex -- ASCII boundary is intentional for IDN detection.
    if (/[^\x00-\x7f]/u.test(host) || host.split(".").some(label => /^xn--[a-z0-9-]+$/i.test(label))) {
      idnRefs.set(header.index, evidence(header));
      if (idnRefs.size >= LIMITS.MAX_EVIDENCE_PER_FINDING) break;
    }
  }
  if (idnRefs.size) add({ ruleId: "DET-029", category: "identity", title: "Internationalized mailbox domain representation",
    description: "A reported sender or reply domain contains Unicode or an IDN A-label prefix.",
    severity: "informational", confidence: "high", evidence: [...idnRefs.values()],
    limitations: "Internationalized domains can be legitimate. No IDNA validity, confusable matching, ownership or impersonation is established.",
    recommendedAction: "Inspect the actual mailbox domain and verify the intended sender independently.", correlationGroup: "sender-identity" });
  if (findings.length <= LIMITS.MAX_FINDINGS) return findings;
  onLimit();
  // Reserve the strongest representative of every triggered rule before
  // allocating remaining slots by severity. Stable sorting preserves ties.
  const ordered = findings.sort((a, b) => rank[b.severity] - rank[a.severity]);
  const representatives = new Map<string, SecurityFinding>();
  for (const finding of ordered) {
    if (!representatives.has(finding.ruleId)) representatives.set(finding.ruleId, finding);
  }
  const selected = new Set(representatives.values());
  for (const finding of ordered) {
    if (selected.size >= LIMITS.MAX_FINDINGS) break;
    selected.add(finding);
  }
  return ordered.filter(f => selected.has(f)).slice(0, LIMITS.MAX_FINDINGS)
    .map((f, i) => ({ ...f, id: `F-${String(i + 1).padStart(3, "0")}` }));
}