import { safeDecode, SINGLETONS, EXPECTED } from "../parser/parse";
import { parseRfc5322Date } from "../parser/date";
import { SUMMARY_WARNING, emptyExchangeEvidence, SUMMARY_EVIDENCE_BYTES, isSummaryEvidenceHeader } from "../summary-evidence";
import { extractAddresses } from "../parser/addresses";
import { IssueSink } from "../parser/issues";
import { canOmitHeaderValue } from "../evidence-omission";
import { analyzeRouting } from "../routing";
import { analyzeAuthentication } from "../authentication";
import { analyzeExchange } from "../exchange";
import { analyzeIdentity } from "../identity";
import { analyzeVendors } from "../vendors";
import { detectFindings } from "../detection";
import { CompletenessSchema, INCOMPLETE_WARNING, AnalyzerLimitReasonSchema, type AnalyzerLimitReason } from "./completeness";
import { fitsReportBudget } from "../report-budget";
import { lowerAscii, trimWsp, unfold } from "../parser/text";
import { assessRisk } from "../risk/assessor";
import { analyzeMetadata } from "../metadata";
import { MetadataAnalysisSchema } from "./metadata";
import { VendorAnalysisSchema } from "./vendor";
import { z } from "zod";
import { LIMITS } from "../limits";
import { untrustedText } from "./common";
import { AuthenticationFindingSchema } from "./authentication";
import { ExchangeAnalysisSchema } from "./exchange";
import { ParsedEmailSchema } from "./parsed-email";
import { RiskAssessmentSchema } from "./risk";
import { RoutingHopSchema } from "./routing";
import { SecurityFindingSchema } from "./finding";

/** Compare extracted fields without depending on object property order. */
function sameMetadataFields(actual: Record<string, string> | undefined, expected: Record<string, string> | undefined): boolean {
  if (actual === undefined || expected === undefined) return actual === expected;
  return Object.keys(actual).length === Object.keys(expected).length &&
    Object.keys(expected).every(key => Object.prototype.hasOwnProperty.call(actual, key) && actual[key] === expected[key]);
}

export const REPORT_BUDGET_ISSUE = "Report exceeds serialized byte budget.";

const ReportStructureSchema = z
  .object({
    schemaVersion: z.literal("3.10"),
    completeness: CompletenessSchema,
    trustBoundary: z.object({ status: z.literal("unestablished"), reason: z.literal("no-trusted-receiving-context") }).strict(),
    reportId: z.string().regex(/^hg-[a-z0-9]{16,32}$/),
    engineVersion: z.literal("0.0.0"),
    generatedAt: z.string().datetime({ offset: true }),
    input: z.object({ kind: z.enum(["raw-headers", "eml"]), sizeBytes: z.number().int().nonnegative() }).strict(),
    parsed: ParsedEmailSchema,
    evidenceMode: z.literal("summary-only").optional(),
    omittedHeaderValueIndices: z.array(z.number().int().nonnegative()).min(1).max(LIMITS.MAX_HEADER_COUNT).optional(),
    authentication: z.array(AuthenticationFindingSchema).max(LIMITS.MAX_AUTH_FINDINGS),
    exchange: ExchangeAnalysisSchema,
    vendors: VendorAnalysisSchema.optional(),
    metadata: MetadataAnalysisSchema.optional(),
    routing: z.array(RoutingHopSchema).max(LIMITS.MAX_HOPS),
    findings: z.array(SecurityFindingSchema).max(LIMITS.MAX_FINDINGS),
    risk: RiskAssessmentSchema,
    independentChecksPerformed: z.tuple([]),
    limitations: z.array(untrustedText(1_000)).min(1).max(LIMITS.MAX_LIMITATIONS),
  })
  .strict()
  .superRefine((report, ctx) => {
    if (!fitsReportBudget(report)) {
      ctx.addIssue({ code: "custom", message: REPORT_BUDGET_ISSUE });
      return;
    }
    // Diagnostic excerpts are untrusted input, not verification claims. Validate
    // the generated message format; discarded source lines cannot be replayed.
    const malformedFormats = [
      /^Continuation line with no preceding header ignored: [\s\S]*$/,
      /^Line is not a valid header field and was not parsed: [\s\S]*$/,
      /^Obsolete whitespace before colon in header "[\s\S]*"\.$/,
      /^\d+ line\(s\) contain a bare CR character, which parsers may interpret differently\.$/,
    ];
    for (const issue of report.parsed.issues) {
      if (issue.code === "malformed-header-line" &&
          issue.message !== "Whitespace-only continuation line treated as part of the previous header." &&
          issue.message !== "Leading mbox 'From ' envelope line ignored." &&
          !malformedFormats.some(pattern => pattern.test(issue.message))) {
        ctx.addIssue({ code: "custom", path: ["parsed", "issues"], message: "Invalid malformed-header diagnostic format." });
      }
    }
    const headers = new Map(report.parsed.headers.map(h => [h.index, h]));
    const summaryOnly = report.evidenceMode === "summary-only";
    const omitted = new Set(report.omittedHeaderValueIndices ?? []);
    if (omitted.size !== (report.omittedHeaderValueIndices?.length ?? 0) ||
        [...omitted].some(i => {
          const h = headers.get(i);
          return !h || h.rawValue !== "" || h.unfoldedValue !== "" || h.decodedValue !== null ||
            (!summaryOnly && !canOmitHeaderValue(report, i));
        }) || (omitted.size > 0 && (report.metadata !== undefined || report.vendors !== undefined))) {
      ctx.addIssue({ code: "custom", path: ["omittedHeaderValueIndices"], message: "Invalid omitted header evidence." });
    }
    if (summaryOnly && (omitted.size === 0 ||
        report.parsed.headers.some(h => !omitted.has(h.index) && !isSummaryEvidenceHeader(h.normalizedName)) ||
        !fitsReportBudget(report.parsed.headers.filter(h => !omitted.has(h.index)), SUMMARY_EVIDENCE_BYTES) ||
        !fitsReportBudget(report.authentication, SUMMARY_EVIDENCE_BYTES) ||
        report.authentication.some(a => a.evidence.some(e => omitted.has(e.headerIndex))) ||
        report.routing.length ||
        JSON.stringify(report.exchange) !== JSON.stringify(emptyExchangeEvidence()) ||
        report.parsed.to.length || report.parsed.cc.length || report.parsed.subject !== null ||
        report.parsed.date !== null || report.parsed.messageId !== null ||
        !report.limitations.includes(SUMMARY_WARNING) || !report.risk.limitations.includes(SUMMARY_WARNING))) {
      ctx.addIssue({ code: "custom", path: ["evidenceMode"], message: "Invalid summary-only evidence disclosure." });
    }
    const expectedIndex = new Map<string, number[]>();
    report.parsed.headers.forEach((h, i) => {
      if (h.index !== i || h.normalizedName !== lowerAscii(h.name) || h.unfoldedValue !== trimWsp(unfold(h.rawValue))) {
        ctx.addIssue({ code: "custom", path: ["parsed", "headers", i], message: "Inconsistent header position or normalization." });
      }
      const indices = expectedIndex.get(h.normalizedName) ?? [];
      indices.push(i);
      expectedIndex.set(h.normalizedName, indices);
    });
    // Zod record parsing may omit __proto__; never use that key for lookup.
    const actualIndex = Object.entries(report.parsed.headerIndexByName).filter(([name]) => name !== "__proto__");
    expectedIndex.delete("__proto__");
    if (actualIndex.length !== expectedIndex.size || actualIndex.some(([name, indices]) => {
      const expected = expectedIndex.get(name);
      return !expected || indices.length !== expected.length || indices.some((index, i) => index !== expected[i]);
    })) {
      ctx.addIssue({ code: "custom", path: ["parsed", "headerIndexByName"], message: "Header lookup does not match parsed evidence." });
    }
    const addressSink = new IssueSink();
    if (!summaryOnly) {
      for (const h of report.parsed.headers) {
        if (h.decodedValue !== safeDecode(h.unfoldedValue, addressSink)) {
          ctx.addIssue({ code: "custom", path: ["parsed", "headers", h.index, "decodedValue"], message: "Decoded header does not match retained evidence." });
        }
      }
      const first = (name: string) => report.parsed.headers[expectedIndex.get(name)?.[0] ?? -1];
      const subject = first("subject"), date = first("date"), mid = first("message-id");
      const expectedSubject = subject ? { raw: subject.unfoldedValue, decoded: subject.decodedValue ?? subject.unfoldedValue } : null;
      const expectedDate = date ? { raw: date.unfoldedValue.slice(0, LIMITS.MAX_FIELD_CHARS), iso: parseRfc5322Date(date.unfoldedValue) } : null;
      const expectedMid = mid ? mid.unfoldedValue.slice(0, LIMITS.MAX_FIELD_CHARS) : null;
      if (JSON.stringify(report.parsed.subject) !== JSON.stringify(expectedSubject) ||
          JSON.stringify(report.parsed.date) !== JSON.stringify(expectedDate) || report.parsed.messageId !== expectedMid) {
        ctx.addIssue({ code: "custom", path: ["parsed"], message: "Derived fields do not match retained evidence." });
      }
      if ([date, mid].some(h => h && h.unfoldedValue.length > LIMITS.MAX_FIELD_CHARS)) addressSink.limits.add("derived-value-limit");
    }
    if (report.input.kind !== report.parsed.inputKind) {
      ctx.addIssue({ code: "custom", path: ["input", "kind"], message: "Input kind does not match parsed evidence." });
    }
    const addressFields = [["from", "from"], ["to", "to"], ["cc", "cc"],
      ["replyTo", "reply-to"], ["returnPath", "return-path"]] as const;
    for (const [field, name] of addressFields) {
      const expected = extractAddresses(report.parsed.headers, expectedIndex.get(name) ?? [], addressSink, field === "returnPath");
      const detached = summaryOnly && field === "from"
        ? report.parsed.from.filter(a => omitted.has(a.sourceHeaderIndex)) : [];
      const actual = summaryOnly && field === "from"
        ? report.parsed.from.filter(a => !omitted.has(a.sourceHeaderIndex)) : report.parsed[field];
      if (detached.some(a => a.displayName !== null || a.address === null) ||
          !fitsReportBudget(detached, SUMMARY_EVIDENCE_BYTES) ||
          JSON.stringify(expected) !== JSON.stringify(actual)) {
        ctx.addIssue({ code: "custom", path: ["parsed", field], message: "Addresses do not match retained evidence." });
      }
    }
    // Validate diagnostics derived from retained headers. Input-only diagnostics
    // and suppression history cannot be reconstructed from a report alone.
    const diagnosticSink = new IssueSink();
    if (report.parsed.headers.length === 0) diagnosticSink.add("missing-expected-header", "No header fields were found.");
    else for (const name of EXPECTED) if (!expectedIndex.has(name)) diagnosticSink.add("missing-expected-header", `Header "${name}" is not present (not necessarily an error for partial header pastes).`);
    for (const name of SINGLETONS) {
      const indices = expectedIndex.get(name) ?? [];
      if (indices.length > 1) diagnosticSink.add("duplicate-singleton-header", `Header "${name}" appears ${indices.length} times; RFC 5322 allows one. The first occurrence is used.`, indices[1] ?? null);
    }
    const dateHeader = report.parsed.headers[expectedIndex.get("date")?.[0] ?? -1];
    if (dateHeader && (omitted.has(dateHeader.index) || parseRfc5322Date(dateHeader.unfoldedValue) === null)) {
      diagnosticSink.add("unparseable-date", "The Date header is not a valid RFC 5322 date with a time zone.", dateHeader.index);
    }
    const diagnosticKey = (issue: { code: string; message: string; headerIndex: number | null }) =>
      JSON.stringify([issue.code, issue.message, issue.headerIndex]);
    const reproducible = new Set([...diagnosticSink.items, ...addressSink.items].map(diagnosticKey));
    for (const issue of report.parsed.issues) {
      if (issue.code !== "missing-expected-header" && issue.code !== "duplicate-singleton-header" &&
          issue.code !== "unparseable-date" && issue.code !== "unparseable-address") continue;
      // Summary-only address extraction may depend on omitted earlier fields.
      // Require a generated format tied to a real address header in that mode.
      const h = issue.headerIndex === null ? undefined : headers.get(issue.headerIndex);
      const prefix = h ? `Address in "${h.name}" is not a valid addr-spec: ` : "";
      const summaryAddress = summaryOnly && issue.code === "unparseable-address" && h &&
        addressFields.some(([, name]) => name === h.normalizedName) &&
        (issue.message === `Could not parse addresses in "${h.name}".` ||
          (h.normalizedName !== "return-path" && issue.message === `No address found for an entry in "${h.name}".`) ||
          (issue.message.startsWith(prefix) && issue.message.length <= prefix.length + 61));
      if (!reproducible.has(diagnosticKey(issue)) && !summaryAddress) {
        ctx.addIssue({ code: "custom", path: ["parsed", "issues"], message: "Parser diagnostic does not match retained evidence." });
      }
    }
    // Diagnostic suppression depends on input diagnostics that may not survive in the report.
    for (const reason of addressSink.limits) {
      if (reason !== "diagnostic-limit" && !report.parsed.limitReasons.includes(reason)) {
        ctx.addIssue({ code: "custom", path: ["parsed", "limitReasons"], message: "Missing reproducible address limit." });
      }
    }
    // Offline reports cannot establish a trusted receiving boundary.
    const matchesEvidence = (ref: { headerIndex: number; headerName: string }): boolean => {
      const h = headers.get(ref.headerIndex);
      return !!h && h.name === ref.headerName;
    };
    report.authentication.forEach((finding, i) => {
      const reporter = finding.reportedBy;
      if (finding.trust.level !== "indeterminate" || finding.evidence.some(ref => !matchesEvidence(ref)) ||
          (reporter !== null && (!finding.evidence.some(ref => ref.headerIndex === reporter.headerIndex) ||
            headers.get(reporter.headerIndex)?.normalizedName !== reporter.sourceHeader))) {
        ctx.addIssue({ code: "custom", path: ["authentication", i], message: "Invalid authentication evidence or trust." });
      }
    });
    const routingSeen = new Set<number>();
    report.routing.forEach((hop, i) => {
      if (hop.trust.level !== "indeterminate" || hop.hopIndex !== i || routingSeen.has(hop.headerIndex) ||
          hop.headerIndex !== hop.evidence.headerIndex || hop.rawValue !== headers.get(hop.headerIndex)?.rawValue ||
          !matchesEvidence(hop.evidence) || headers.get(hop.headerIndex)?.normalizedName !== "received") {
        ctx.addIssue({ code: "custom", path: ["routing", i], message: "Invalid routing evidence or trust." });
      }
      routingSeen.add(hop.headerIndex);
    });
    if (report.exchange.trust.level !== "indeterminate") {
      ctx.addIssue({ code: "custom", path: ["exchange", "trust"], message: "Unsupported Exchange trust upgrade." });
    }
    report.findings.forEach((finding, i) => {
      const seen = new Set<number>();
      finding.evidence.forEach((ref, j) => {
        const h = headers.get(ref.headerIndex);
        if (!h || h.name !== ref.headerName || seen.has(ref.headerIndex)) {
          ctx.addIssue({ code: "custom", path: ["findings", i, "evidence", j], message: "Invalid or repeated finding evidence." });
        }
        seen.add(ref.headerIndex);
      });
    });
    const findingIds = new Set(report.findings.map(f => f.id));
    if (findingIds.size !== report.findings.length) {
      ctx.addIssue({ code: "custom", path: ["findings"], message: "Repeated finding identifier." });
    }
    const analyzerReasons = new Set<AnalyzerLimitReason>();
    if (!summaryOnly) {
    const routing = analyzeRouting(report.parsed, () => analyzerReasons.add("routing-hop-limit"));
    const auth = analyzeAuthentication(report.parsed, () => analyzerReasons.add("authentication-finding-limit"), () => analyzerReasons.add("authentication-property-limit"), () => analyzerReasons.add("authentication-uncertainty"));
    const exchange = analyzeExchange(report.parsed, () => analyzerReasons.add("exchange-entry-limit"), () => analyzerReasons.add("exchange-uncertainty"));
    const identity = analyzeIdentity(report.parsed, auth.findings, () => analyzerReasons.add("identity-uncertainty"));
    const vendors = analyzeVendors(report.parsed);
    if (report.vendors) {
      const expected = VendorAnalysisSchema.safeParse(vendors);
      if (!expected.success || JSON.stringify(expected.data) !== JSON.stringify(report.vendors)) {
        ctx.addIssue({ code: "custom", path: ["vendors"], message: "Vendor observations do not match retained evidence." });
      }
    }
    const replayFindings = detectFindings({ parsed: report.parsed, routing: routing.hops, authentication: auth.findings, exchange, identity, vendors: vendors.observations, authenticationDiagnostics: auth.diagnostics }, () => analyzerReasons.add("detection-finding-limit"));
    {
      const replay = z.object({ findings: z.array(SecurityFindingSchema), routing: z.array(RoutingHopSchema),
        authentication: z.array(AuthenticationFindingSchema), exchange: ExchangeAnalysisSchema }).safeParse({
        findings: replayFindings, routing: routing.hops, authentication: auth.findings, exchange,
      });
      if (!replay.success || JSON.stringify(replay.data) !== JSON.stringify({ findings: report.findings,
        routing: report.routing, authentication: report.authentication, exchange: report.exchange })) {
        ctx.addIssue({ code: "custom", path: ["findings"], message: "Retained evidence does not reproduce analyzer results." });
      }
    }
    {
      const incomplete = report.parsed.limitReasons.length > 0 || analyzerReasons.size > 0;
      const risk = assessRisk(report.findings, incomplete);
      const unique = [...new Set([
        ...(incomplete ? [risk.limitations[0]!] : []),
        "HeaderGuard performs local header analysis only.",
        "No independent cryptographic verification was performed.",
        ...routing.limitations, ...auth.limitations, ...exchange.notes, ...identity.limitations, ...risk.limitations,
      ])];
      const bounded = unique.length <= LIMITS.MAX_LIMITATIONS ? unique : [...unique.slice(0, LIMITS.MAX_LIMITATIONS - 1), "Additional analysis limitations omitted."];
      const missing = [!report.metadata && "metadata", !report.vendors && "vendor observations"].filter(Boolean).join(" and ");
      const prefix = missing ? [`Partial report: ${missing} omitted from output due to the report size limit. Findings were evaluated before omission.`] : [];
      if (omitted.size) prefix.unshift("Partial report: unreferenced header values omitted due to the report size limit; header names and indices retained. Findings were evaluated before omission.");
      if (JSON.stringify(report.limitations) !== JSON.stringify([...prefix, ...bounded].slice(0, LIMITS.MAX_LIMITATIONS)) ||
          JSON.stringify(report.risk.limitations) !== JSON.stringify([...prefix, ...risk.limitations].slice(0, LIMITS.MAX_LIMITATIONS))) {
        ctx.addIssue({ code: "custom", path: ["limitations"], message: "Limitations do not match replayed analysis." });
      }
    }
    } else {
      // Original analyzer reasons cannot be replayed from omitted values.
      for (const reason of report.completeness.reasons) {
        if (AnalyzerLimitReasonSchema.safeParse(reason).success) analyzerReasons.add(reason as AnalyzerLimitReason);
      }
    }
    const incomplete = report.parsed.limitReasons.length > 0 || analyzerReasons.size > 0;
    const expectedReasons = [...report.parsed.limitReasons, ...analyzerReasons, ...(!report.metadata ? ["metadata-omitted"] : []), ...(!report.vendors ? ["vendor-observations-omitted"] : []), ...(omitted.size ? ["header-values-omitted"] : []), ...(summaryOnly ? ["semantic-replay-unavailable"] : [])];
    const partial = !report.metadata || !report.vendors || omitted.size > 0;
    const expectedRisk = assessRisk(report.findings, incomplete);
    if (report.completeness.headerAnalysis !== (incomplete ? "incomplete" : "complete") ||
        report.completeness.reportOutput !== (partial ? "partial" : "complete") ||
        report.completeness.reasons.length !== expectedReasons.length ||
        new Set(report.completeness.reasons).size !== expectedReasons.length ||
        !expectedReasons.every(r => report.completeness.reasons.some(actual => actual === r)) ||
        report.risk.summary !== (partial ? "Partial report. " : "") + expectedRisk.summary ||
        (incomplete && (!report.limitations.includes(INCOMPLETE_WARNING) || !report.risk.limitations.includes(INCOMPLETE_WARNING))) ||
        (partial && (!report.limitations.some(l => l.startsWith("Partial report:")) || !report.risk.limitations.some(l => l.startsWith("Partial report:"))))) {
      ctx.addIssue({ code: "custom", path: ["completeness"], message: "Inconsistent completeness or risk disclosure." });
    }
    if (JSON.stringify(report.risk.rationale) !== JSON.stringify(expectedRisk.rationale)) {
      ctx.addIssue({ code: "custom", path: ["risk", "rationale"], message: "Risk rationale does not match findings." });
    }
    const sameIds = (actual: string[], expected: string[]): boolean =>
      actual.length === expected.length && new Set(actual).size === actual.length && expected.every(id => actual.includes(id));
    if (report.risk.classification !== expectedRisk.classification || report.risk.confidence !== expectedRisk.confidence || !sameIds(report.risk.contributingFindingIds, expectedRisk.contributingFindingIds)) {
      ctx.addIssue({ code: "custom", path: ["risk"], message: "Risk classification or contributors do not match findings." });
    }
    const expectedGroups = new Map(expectedRisk.correlationGroups.map(g => [g.groupId, g]));
    const groupIds = new Set(report.risk.correlationGroups.map(g => g.groupId));
    if (groupIds.size !== report.risk.correlationGroups.length || groupIds.size !== expectedGroups.size || report.risk.correlationGroups.some(g => {
      const expected = expectedGroups.get(g.groupId);
      return !expected || g.note !== expected.note || !sameIds(g.findingIds, expected.findingIds);
    })) {
      ctx.addIssue({ code: "custom", path: ["risk", "correlationGroups"], message: "Risk correlation groups do not match findings." });
    }
    if (report.metadata) {
      const replay = analyzeMetadata(report.parsed);
      const actual = report.metadata;
      if (JSON.stringify(actual.limitations) !== JSON.stringify(replay.limitations) ||
          actual.observations.length !== replay.observations.length ||
          actual.observations.some((o, i) => {
            const expected = replay.observations[i];
            return !expected || o.category !== expected.category || o.status !== expected.status ||
              o.value !== expected.value || o.evidence.headerIndex !== expected.evidence.headerIndex ||
              o.evidence.headerName !== expected.evidence.headerName || o.evidence.note !== expected.evidence.note ||
              o.trust.level !== expected.trust.level || o.trust.basis !== expected.trust.basis ||
              !sameMetadataFields(o.fields, expected.fields);
          })) {
        ctx.addIssue({ code: "custom", path: ["metadata"], message: "Metadata does not match retained evidence." });
      }
    }
    const seen = new Set<number>();
    report.vendors?.observations.forEach((o, i) => {
      const h = headers.get(o.evidence.headerIndex);
      if (!h || h.name !== o.evidence.headerName || seen.has(o.evidence.headerIndex)) {
        ctx.addIssue({ code: "custom", path: ["vendors", "observations", i, "evidence"], message: "Invalid or repeated vendor evidence reference." });
      }
      seen.add(o.evidence.headerIndex);
    });
  });
/** Default validation requires replayable evidence. */
export const AnalysisReportSchema = ReportStructureSchema.superRefine((report, ctx) => {
  if (report.evidenceMode === "summary-only") {
    ctx.addIssue({ code: "custom", path: ["evidenceMode"], message: "Summary-only reports cannot be semantically verified." });
  }
});

/** Explicit opt-in for non-replayable summaries. Structural consistency only;
 * neither original findings nor authenticity can be established. */
export const SummaryOnlyReportSchema = ReportStructureSchema.superRefine((report, ctx) => {
  if (report.evidenceMode !== "summary-only") {
    ctx.addIssue({ code: "custom", path: ["evidenceMode"], message: "Expected summary-only evidence." });
  }
});
export type AnalysisReport = z.infer<typeof AnalysisReportSchema>;
