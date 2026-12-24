import type { AnalysisReport } from "./schemas";

/** Never omit values referenced by retained findings or structured observations.
 * Derived parser fields also retain their source values. */
export function canOmitHeaderValue(report: AnalysisReport, index: number): boolean {
  const h = report.parsed.headers[index];
  if (!h || ["from", "to", "cc", "reply-to", "return-path", "subject", "date", "message-id"].includes(h.normalizedName)) return false;
  return !report.findings.some(f => f.evidence.some(e => e.headerIndex === index)) &&
    !report.authentication.some(f => f.evidence.some(e => e.headerIndex === index)) &&
    !report.routing.some(hop => hop.headerIndex === index) &&
    !report.exchange.entries.some(e => e.headerIndex === index);
}
