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
  authentication: AuthenticationFinding[];
  routing: RoutingHop[];
  exchange: ExchangeAnalysis;
  identity: IdentityAnalysis;
  authenticationDiagnostics?: readonly AuthenticationDiagnostic[];
}

type RuleFinding = Omit<SecurityFinding, "id">;

export function detectFindings(
  input: DetectionInput,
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
        header.name === ref.headerName &&
        header.rawValue === ref.rawValue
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
      finding.mechanism !== "unknown",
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

  if (findings.length <= LIMITS.MAX_FINDINGS) return findings;
  return findings.sort((a, b) => rank[b.severity] - rank[a.severity])
    .slice(0, LIMITS.MAX_FINDINGS).map((f, i) => ({ ...f, id: `F-${String(i + 1).padStart(3, "0")}` }));
}