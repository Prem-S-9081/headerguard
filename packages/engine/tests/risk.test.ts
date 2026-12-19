import { describe, expect, it } from "vitest";

import {
  assessRisk,
  RiskAssessmentSchema,
  type SecurityFinding,
} from "../src";

function finding(
  overrides: Partial<SecurityFinding> = {},
): SecurityFinding {
  return {
    id: "F-001",
    ruleId: "DET-001",
    category: "authentication",
    title: "Reported authentication failure",
    description: "Reported failure.",
    severity: "low",
    confidence: "low",
    evidence: [
      {
        headerIndex: 0,
        headerName: "Authentication-Results",
        rawValue: "mx.example; spf=fail",
        note: null,
      },
    ],
    limitations: "Not independently verified.",
    recommendedAction: "Review receiver logs.",
    correlationGroup: "authentication",
    ...overrides,
  };
}

describe("Risk assessor", () => {
  it("handles empty findings", () => {
    const risk = assessRisk([]);

    expect(risk.classification)
      .toBe("informational");

    expect(risk.contributingFindingIds)
      .toEqual([]);

    expect(
      RiskAssessmentSchema.safeParse(risk).success,
    ).toBe(true);
  });

  it("does not declare an empty report safe", () => {
    const risk = assessRisk([]);

    expect(risk.summary)
      .toMatch(/insufficient evidence/i);
  });

  it("does not escalate one authentication failure", () => {
    const risk = assessRisk([finding()]);

    expect(risk.classification).toBe("low");
  });

  it("does not add correlated authentication failures", () => {
    const risk = assessRisk([
      finding(),
      finding({ id: "F-002" }),
      finding({ id: "F-003" }),
    ]);

    expect(risk.classification).toBe("low");
    expect(risk.correlationGroups).toHaveLength(1);

    expect(risk.contributingFindingIds)
      .toHaveLength(1);
  });

  it("retains the strongest supported classification", () => {
    const risk = assessRisk([
      finding(),
      finding({
        id: "F-002",
        ruleId: "DET-002",
        category: "identity",
        severity: "medium",
        correlationGroup: "sender-identity",
      }),
    ]);

    expect(risk.classification).toBe("medium");
  });

  it("excludes findings without evidence", () => {
    const risk = assessRisk([
      finding({
        severity: "critical",
        evidence: [],
      }),
    ]);

    expect(risk.classification)
      .toBe("informational");
  });

  it("does not increase confidence from repeated findings", () => {
    const risk = assessRisk(
      Array.from(
        { length: 100 },
        (_, index) =>
          finding({
            id: `F-${String(index + 1).padStart(3, "0")}`,
          }),
      ),
    );

    expect(risk.confidence).toBe("low");
    expect(risk.classification).toBe("low");
  });

  it("bounds report correlation groups", () => {
    const risk = assessRisk(
      Array.from(
        { length: 200 },
        (_, index) =>
          finding({
            id: `F-${String(index + 1).padStart(3, "0")}`,
            correlationGroup: `group-${index}`,
          }),
      ),
    );

    expect(risk.correlationGroups.length)
      .toBeLessThanOrEqual(50);

    expect(risk.rationale.length)
      .toBeLessThanOrEqual(50);

    expect(
      RiskAssessmentSchema.safeParse(risk).success,
    ).toBe(true);
  });
});
it("AUD-004 retains the strongest groups and all contributing references", () => {
  const risk = assessRisk(Array.from({length: 60}, (_, i) => finding({
    id: `F-${String(i + 1).padStart(3, "0")}`, correlationGroup: `group-${i}`,
    severity: i === 59 ? "critical" : "low",
  })));
  expect(risk.classification).toBe("critical");
  expect(risk.contributingFindingIds).toContain("F-060");
  const retained = new Set(risk.correlationGroups.flatMap(g => g.findingIds));
  expect(risk.contributingFindingIds.every(id => retained.has(id))).toBe(true);
});

it("discloses finding truncation and never uses omitted evidence", () => {
  const findings = Array.from({ length: 201 }, (_, i) => finding({
    id: `F-${String(i + 1).padStart(3, "0")}`,
    severity: i === 200 ? "critical" : "low",
  }));
  const risk = assessRisk(findings);
  expect(risk.classification).toBe("low");
  expect(risk.limitations).toContain("Additional findings were omitted because the finding limit was exceeded.");
  expect(risk.correlationGroups.flatMap(g => g.findingIds)).not.toContain("F-201");
  expect(RiskAssessmentSchema.safeParse(risk).success).toBe(true);
});

it("uses individual finding IDs when correlation is absent and retains the strongest correlated finding", () => {
  const risk = assessRisk([
    finding({ correlationGroup: null }),
    finding({ id: "F-002", correlationGroup: null }),
    finding({ id: "F-003", severity: "low" }),
    finding({ id: "F-004", severity: "high" }),
  ]);
  expect(risk.classification).toBe("high");
  expect(risk.correlationGroups).toHaveLength(3);
  expect(risk.contributingFindingIds).toEqual(["F-004", "F-001", "F-002"]);
  expect(RiskAssessmentSchema.safeParse(risk).success).toBe(true);
});
