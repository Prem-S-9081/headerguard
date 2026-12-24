import { LIMITS } from "./limits";
import { fitsReportBudget } from "./report-budget";
import { AnalysisReportSchema, SummaryOnlyReportSchema, type AnalysisReport } from "./schemas";
import { SUMMARY_WARNING, emptyExchangeEvidence, SUMMARY_EVIDENCE_BYTES, isSummaryEvidenceHeader } from "./summary-evidence";
import { canOmitHeaderValue } from "./evidence-omission";

/** Prefer optional observation omission; then omit unreferenced header values
 * only if retained evidence reproduces analyzer results. Otherwise fail closed. */
export function fitAnalysisReport(report: AnalysisReport, limit: number = LIMITS.MAX_REPORT_BYTES): AnalysisReport | null {
  if (fitsReportBudget(report, limit)) return report;
  const { metadata, vendors, ...core } = report;
  const omitted = [metadata && "metadata", vendors && "vendor observations"].filter(Boolean).join(" and ");
  if (!omitted) return null;
  const warning = `Partial report: ${omitted} omitted from output due to the report size limit. Findings were evaluated before omission.`;
  const partial: AnalysisReport = {
    ...core,
    completeness: { ...core.completeness, reportOutput: "partial", reasons: [
      ...core.completeness.reasons, ...(metadata ? ["metadata-omitted" as const] : []),
      ...(vendors ? ["vendor-observations-omitted" as const] : []),
    ] },
    limitations: [warning, ...core.limitations].slice(0, LIMITS.MAX_LIMITATIONS),
    risk: { ...core.risk, summary: `Partial report. ${core.risk.summary}`,
      limitations: [warning, ...core.risk.limitations].slice(0, LIMITS.MAX_LIMITATIONS) },
  };
  if (fitsReportBudget(partial, limit)) return partial;
  const indices = partial.parsed.headers.filter(h =>
    (h.rawValue !== "" || h.unfoldedValue !== "" || h.decodedValue !== null) && canOmitHeaderValue(partial, h.index)
  ).map(h => h.index);

  const omittedIndices = new Set(indices);
  const disclosure = "Partial report: unreferenced header values omitted due to the report size limit; header names and indices retained. Findings were evaluated before omission.";
  const reduced: AnalysisReport = {
    ...partial,
    omittedHeaderValueIndices: indices,
    parsed: { ...partial.parsed, headers: partial.parsed.headers.map(h => omittedIndices.has(h.index)
      ? { ...h, rawValue: "", unfoldedValue: "", decodedValue: null } : h) },
    completeness: { ...partial.completeness, reasons: [...partial.completeness.reasons, "header-values-omitted"] },
    limitations: [disclosure, ...partial.limitations].slice(0, LIMITS.MAX_LIMITATIONS),
    risk: { ...partial.risk, limitations: [disclosure, ...partial.risk.limitations].slice(0, LIMITS.MAX_LIMITATIONS) },
  };
  if (indices.length && fitsReportBudget(reduced, limit) && AnalysisReportSchema.safeParse(reduced).success) return reduced;
  // Last resort: preserve findings and risk, not a misleading replayable report.
  const summary: AnalysisReport = {
    ...partial,
    evidenceMode: "summary-only",
    omittedHeaderValueIndices: partial.parsed.headers.map(h => h.index),
    parsed: { ...partial.parsed, headers: partial.parsed.headers.map(h => ({ ...h, rawValue: "", unfoldedValue: "", decodedValue: null })),
      from: [], to: [], cc: [], replyTo: [], returnPath: [], subject: null, date: null, messageId: null },
    routing: [], authentication: [], exchange: emptyExchangeEvidence(),
    completeness: { ...partial.completeness, reasons: [...partial.completeness.reasons, "header-values-omitted", "semantic-replay-unavailable"] },
    limitations: [SUMMARY_WARNING, ...partial.limitations].slice(0, LIMITS.MAX_LIMITATIONS),
    risk: { ...partial.risk, limitations: [SUMMARY_WARNING, ...partial.risk.limitations].slice(0, LIMITS.MAX_LIMITATIONS) },
  };
  // Keep whole, bounded evidence rather than cutting mailbox or auth syntax.
  const retained = new Set<number>();
  const candidates = partial.parsed.headers.filter(h => isSummaryEvidenceHeader(h.normalizedName))
    .sort((a, b) => Number(b.normalizedName === "from") - Number(a.normalizedName === "from"));
  const selected: typeof candidates = [];
  for (const h of candidates) {
    if (fitsReportBudget([...selected, h], SUMMARY_EVIDENCE_BYTES)) {
      selected.push(h);
      retained.add(h.index);
    }
  }
  const withEvidence: AnalysisReport = {
    ...summary,
    omittedHeaderValueIndices: partial.parsed.headers.filter(h => !retained.has(h.index)).map(h => h.index),
    parsed: { ...summary.parsed,
      headers: partial.parsed.headers.map((h, i) => retained.has(h.index) ? h : summary.parsed.headers[i]!),
      from: partial.parsed.from.flatMap(a => retained.has(a.sourceHeaderIndex) ? [a] :
        a.address !== null ? [{ ...a, displayName: null }] : []),
      replyTo: partial.parsed.replyTo.filter(a => retained.has(a.sourceHeaderIndex)),
      returnPath: partial.parsed.returnPath.filter(a => retained.has(a.sourceHeaderIndex)),
    },
    authentication: partial.authentication.filter(a => a.evidence.every(e => retained.has(e.headerIndex))),
  };
  // Detached sender observations are explicitly non-replayable and separately bounded.
  const detached = withEvidence.parsed.from.filter(a => !retained.has(a.sourceHeaderIndex));
  if (!fitsReportBudget(detached, SUMMARY_EVIDENCE_BYTES)) {
    const selected: typeof detached = [];
    for (const a of detached) {
      if (fitsReportBudget([...selected, a], SUMMARY_EVIDENCE_BYTES)) selected.push(a);
    }
    const keep = new Set(selected);
    withEvidence.parsed.from = withEvidence.parsed.from.filter(a => retained.has(a.sourceHeaderIndex) || keep.has(a));
  }
  if (!fitsReportBudget(withEvidence.authentication, SUMMARY_EVIDENCE_BYTES)) withEvidence.authentication = [];
  if (fitsReportBudget(withEvidence, limit) && SummaryOnlyReportSchema.safeParse(withEvidence).success) return withEvidence;
  return fitsReportBudget(summary, limit) && SummaryOnlyReportSchema.safeParse(summary).success ? summary : null;
}
