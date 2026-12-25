import type { AnalysisReport } from "./schemas";

export const SUMMARY_WARNING = "Partial report: header values and detailed analyzer outputs selectively omitted due to the report size limit. Retained identity and authentication evidence may be incomplete. Sender addresses may be retained without their original header values or display names; these observations cannot be independently replayed. Findings and risk were calculated before omission; independent semantic replay is unavailable.";

export function emptyExchangeEvidence(): AnalysisReport["exchange"] {
  return { present: false, trust: { level: "indeterminate", basis: SUMMARY_WARNING },
    entries: [], scl: null, pcl: null, networkMessageId: null, authAs: null, authSource: null, notes: [SUMMARY_WARNING] };
}

export const SUMMARY_EVIDENCE_BYTES = 64 * 1024;
export function isSummaryEvidenceHeader(name: string): boolean {
  return ["from", "reply-to", "return-path", "authentication-results", "received-spf", "dkim-signature", "arc-authentication-results", "arc-seal", "arc-message-signature"].includes(name);
}
