import { describe, expect, it } from "vitest";
import { AuthenticationFindingSchema, EmailInputSchema, InterpretationSchema, LIMITS, RiskAssessmentSchema, SecurityFindingSchema } from "../src";

const evidence = { headerIndex: 0, headerName: "Authentication-Results", rawValue: "spf=softfail", note: null };
const auth = {
  mechanism: "spf", reportedResult: "softfail", rawResult: "softfail",
  reportedBy: { authservId: "mx.example.net", sourceHeader: "authentication-results", headerIndex: 0 },
  trust: { level: "indeterminate", basis: "No trust boundary established" },
  provenance: "reported-in-header", independentlyVerified: false,
  identities: { mailFromDomain: null, headerFromDomain: null, signingDomain: null, signingSelector: null },
  properties: {}, alignment: null, arcInstance: null, explanation: "Reported by the receiving server.", evidence: [evidence],
};

describe("EmailInput", () => {
  it("accepts bounded header text", () => {
    expect(EmailInputSchema.safeParse({ kind: "raw-headers", text: "From: a@example.com" }).success).toBe(true);
  });
  it("rejects empty and oversized input", () => {
    expect(EmailInputSchema.safeParse({ kind: "raw-headers", text: "" }).success).toBe(false);
    expect(EmailInputSchema.safeParse({ kind: "raw-headers", text: "a".repeat(LIMITS.MAX_HEADER_TEXT_CHARS + 1) }).success).toBe(false);
    expect(EmailInputSchema.safeParse({ kind: "eml", fileName: null, bytes: new Uint8Array(LIMITS.MAX_EML_BYTES + 1) }).success).toBe(false);
  });
  it("rejects path-like file names", () => {
    expect(EmailInputSchema.safeParse({ kind: "eml", fileName: "../x.eml", bytes: new Uint8Array(1) }).success).toBe(false);
  });
});

describe("epistemic guards", () => {
  it("accepts a reported result", () => { expect(AuthenticationFindingSchema.safeParse(auth).success).toBe(true); });
  it("rejects any claim of independent verification", () => {
    expect(AuthenticationFindingSchema.safeParse({ ...auth, independentlyVerified: true }).success).toBe(false);
  });
  it("represents unknown vendor codes without a guessed meaning", () => {
    expect(InterpretationSchema.safeParse({ status: "unknown" }).success).toBe(true);
    expect(InterpretationSchema.safeParse({ status: "unknown", meaning: "probably spam" }).success).toBe(false);
  });
  it("rejects numeric risk scores", () => {
    const risk = { classification: "low", summary: "s", rationale: [], contributingFindingIds: [], correlationGroups: [], confidence: "low", limitations: [] };
    expect(RiskAssessmentSchema.safeParse(risk).success).toBe(true);
    expect(RiskAssessmentSchema.safeParse({ ...risk, score: 87 }).success).toBe(false);
  });
  it("requires evidence on every finding", () => {
    const finding = { id: "F-001", ruleId: "DET-002", category: "identity", title: "t", description: "d", severity: "medium", confidence: "medium", evidence: [], limitations: "l", recommendedAction: "a", correlationGroup: null };
    expect(SecurityFindingSchema.safeParse(finding).success).toBe(false);
    expect(SecurityFindingSchema.safeParse({ ...finding, evidence: [evidence] }).success).toBe(true);
  });
});
