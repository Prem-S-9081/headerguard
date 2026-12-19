import { describe, expect, it } from "vitest";

import {
  analyzeEmailInput,
  SecurityFindingSchema,
  LIMITS,
} from "../src";

import { raw, crlf } from "./helpers";

const metadata = {
  reportId: "hg-0123456789abcdef",
  generatedAt: "2026-01-01T00:00:00.000Z",
};

function run(...headers: string[]) {
  const result = analyzeEmailInput(
    raw(
      crlf([
        "From: sender@example.com",
        ...headers,
      ]),
    ),
    metadata,
  );

  if (!result.ok) {
    throw new Error(result.error.code);
  }

  return result.value;
}

describe("Detection engine", () => {
  it("correlates multiple authentication failures", () => {
    const report = run(
      "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail",
    );

    const findings = report.findings.filter(
      (finding) => finding.ruleId === "DET-001",
    );

    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("low");

    expect(findings[0]?.correlationGroup)
      .toBe("authentication");
  });

  it("does not treat none as failure", () => {
    const report = run(
      "Authentication-Results: mx.example; spf=none; dkim=none; dmarc=none",
    );

    expect(
      report.findings.some(
        (finding) =>
          finding.ruleId === "DET-001",
      ),
    ).toBe(false);
  });

  it("does not fabricate evidence for missing authentication", () => {
    const report = run();

    expect(report.findings).toEqual([]);

    expect(report.limitations.join(" "))
      .toMatch(/insufficient evidence/i);
  });

  it("detects Reply-To mismatch despite reported passes", () => {
    const report = run(
      "Reply-To: sender@other.example",
      "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass",
    );

    expect(
      report.findings.some(
        (finding) =>
          finding.ruleId === "DET-002",
      ),
    ).toBe(true);
  });

  it("detects conflicting From fields", () => {
    const report = run(
      "From: other@other.example",
    );

    expect(
      report.findings.some(
        (finding) =>
          finding.ruleId === "DET-003",
      ),
    ).toBe(true);
  });

  it("grounds clock skew in adjacent Received headers", () => {
    const report = run(
      "Received: from a.example by b.example; 1 Jan 2026 09:00:00 +0000",
      "Received: from c.example by a.example; 1 Jan 2026 10:00:00 +0000",
    );

    const finding = report.findings.find(
      (item) => item.ruleId === "DET-004",
    );

    expect(finding).toBeDefined();
    expect(finding?.evidence).toHaveLength(2);
  });

  it("flags unknown authentication verdicts", () => {
    const report = run(
      "Authentication-Results: mx.example; spf=unexpected",
    );

    expect(
      report.findings.some(
        (finding) =>
          finding.ruleId === "DET-005",
      ),
    ).toBe(true);
  });

  it("detects conflicting Exchange indicators", () => {
    const report = run(
      "X-MS-Exchange-Organization-SCL: 1",
      "X-MS-Exchange-Organization-SCL: 9",
    );

    expect(
      report.findings.some(
        (finding) =>
          finding.ruleId === "DET-006",
      ),
    ).toBe(true);
  });

  it("does not equate uncertain trust with forgery", () => {
    const report = run(
      "Authentication-Results: mx.example; spf=pass",
    );

    const finding = report.findings.find(
      (item) => item.ruleId === "DET-007",
    );

    expect(finding?.severity)
      .toBe("informational");

    expect(finding?.limitations)
      .toMatch(/does not prove/);
  });

  it("validates every evidence reference", () => {
    const report = run(
      "Reply-To: sender@other.example",
      "Authentication-Results: mx.example; spf=fail; dkim=fail",
      "X-MS-Exchange-Organization-SCL: 1",
      "X-MS-Exchange-Organization-SCL: 9",
    );

    for (const finding of report.findings) {
      expect(
        SecurityFindingSchema.safeParse(
          finding,
        ).success,
      ).toBe(true);

      expect(finding.evidence.length)
        .toBeGreaterThan(0);

      for (const ref of finding.evidence) {
        const header = report.parsed.headers.find(
          (item) => item.index === ref.headerIndex,
        );

        expect(header).toBeDefined();
        expect(ref.headerName).toBe(header?.name);
        expect(ref.rawValue).toBe(header?.rawValue);
      }
    }
  });

  it("bounds findings and evidence", () => {
    const report = run(
      ...Array.from(
        { length: LIMITS.MAX_AUTH_FINDINGS + 10 },
        () =>
          "Authentication-Results: mx.example; spf=fail",
      ),
    );

    expect(report.findings.length)
      .toBeLessThanOrEqual(LIMITS.MAX_FINDINGS);

    for (const finding of report.findings) {
      expect(finding.evidence.length)
        .toBeLessThanOrEqual(
          LIMITS.MAX_EVIDENCE_PER_FINDING,
        );
    }
  });
});