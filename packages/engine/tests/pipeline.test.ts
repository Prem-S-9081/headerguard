import { describe, expect, it } from "vitest";

import {
  analyzeEmail,
  analyzeEmailInput,
  parseEmailInput,
  AnalysisReportSchema,
  LIMITS,
} from "../src";

import {
  raw,
  eml,
  crlf,
  SAMPLE_HEADERS,
} from "./helpers";

const metadata = {
  reportId: "hg-0123456789abcdef",
  generatedAt: "2026-01-01T00:00:00.000Z",
};

describe("Phase 4 pipeline", () => {
  it("rejects invalid input safely", () => {
    expect(analyzeEmailInput(null).ok)
      .toBe(false);

    expect(parseEmailInput(null).ok)
      .toBe(false);
  });

  it("returns a complete schema-valid report", () => {
    const result = analyzeEmail(
      raw(SAMPLE_HEADERS),
      metadata,
    );

    if (!result.ok) {
      throw new Error(result.error.code);
    }

    expect(
      AnalysisReportSchema.safeParse(
        result.value,
      ).success,
    ).toBe(true);

    expect(result.value.schemaVersion)
      .toBe("3.10");

    expect(result.value.reportId)
      .toBe(metadata.reportId);

    expect(result.value.independentChecksPerformed)
      .toEqual([]);
  });

  it("preserves equivalent raw and EML analysis", () => {
    const a = analyzeEmailInput(
      raw(SAMPLE_HEADERS),
      metadata,
    );

    const b = analyzeEmailInput(
      eml(SAMPLE_HEADERS + "\r\nbody"),
      metadata,
    );

    if (!a.ok || !b.ok) {
      throw new Error("Analysis failed");
    }

    expect(a.value.routing)
      .toEqual(b.value.routing);

    expect(a.value.authentication)
      .toEqual(b.value.authentication);

    expect(a.value.exchange)
      .toEqual(b.value.exchange);

    expect(a.value.findings)
      .toEqual(b.value.findings);

    expect(a.value.risk)
      .toEqual(b.value.risk);
  });

  it("handles ordinary headers without inventing findings", () => {
    const result = analyzeEmailInput(
      raw(
        "From: a@example.com\r\nSubject: hello\r\n",
      ),
      metadata,
    );

    if (!result.ok) {
      throw new Error(result.error.code);
    }

    expect(result.value.routing).toEqual([]);
    expect(result.value.authentication).toEqual([]);
    expect(result.value.findings).toEqual([]);
    expect(result.value.exchange.present).toBe(false);

    expect(result.value.risk.classification)
      .toBe("informational");

    expect(result.value.limitations.length)
      .toBeGreaterThan(0);
  });

  it("does not independently verify reported passes", () => {
    const result = analyzeEmailInput(
      raw(
        crlf([
          "From: sender@example.com",
          "Authentication-Results: mx.example; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
        ]),
      ),
      metadata,
    );

    if (!result.ok) {
      throw new Error(result.error.code);
    }

    for (const finding of result.value.authentication) {
      expect(finding.provenance)
        .toBe("reported-in-header");

      expect(finding.independentlyVerified)
        .toBe(false);
    }

    expect(result.value.independentChecksPerformed)
      .toEqual([]);
  });

  it("does not classify correlated failures as malicious", () => {
    const result = analyzeEmailInput(
      raw(
        crlf([
          "From: sender@example.com",
          "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail",
        ]),
      ),
      metadata,
    );

    if (!result.ok) {
      throw new Error(result.error.code);
    }

    expect(result.value.risk.classification)
      .toBe("low");
  });

  it("rejects oversized raw input", () => {
    const result = analyzeEmailInput(
      raw(
        "From: " +
          "x".repeat(
            LIMITS.MAX_HEADER_TEXT_CHARS + 1,
          ),
      ),
      metadata,
    );

    expect(result.ok).toBe(false);

    if (!result.ok) {
      expect(result.error.code)
        .toBe("INPUT_TOO_LARGE");
    }
  });

  it("rejects oversized EML input", () => {
    const result = analyzeEmailInput(
      {
        kind: "eml",
        fileName: "oversized.eml",
        bytes: new Uint8Array(
          LIMITS.MAX_EML_BYTES + 1,
        ),
      },
      metadata,
    );

    expect(result.ok).toBe(false);
  });

  it("rejects malformed input without throwing", () => {
    expect(() =>
      analyzeEmailInput(
        raw("not an email header"),
        metadata,
      ),
    ).not.toThrow();

    expect(
      analyzeEmailInput(
        raw("not an email header"),
        metadata,
      ).ok,
    ).toBe(false);
  });

  it("produces deterministic output with fixed metadata", () => {
    const input = raw(SAMPLE_HEADERS);

    expect(
      analyzeEmailInput(input, metadata),
    ).toEqual(
      analyzeEmailInput(input, metadata),
    );
  });

  it("rejects invalid report metadata", () => {
    const result = analyzeEmailInput(
      raw(SAMPLE_HEADERS),
      {
        reportId: "invalid",
        generatedAt: "invalid",
      },
    );

    expect(result.ok).toBe(false);
  });

  it("bounds report limitations", () => {
    const result = analyzeEmailInput(
      raw(
        crlf([
          "From: sender@example.com",
          ...Array.from(
            { length: 100 },
            () =>
              "Authentication-Results: mx.example; invalid",
          ),
        ]),
      ),
      metadata,
    );

    if (!result.ok) {
      throw new Error(result.error.code);
    }

    expect(result.value.limitations.length)
      .toBeLessThanOrEqual(
        LIMITS.MAX_LIMITATIONS,
      );
  });

  it("references existing findings in risk assessment", () => {
    const result = analyzeEmailInput(
      raw(
        crlf([
          "From: sender@example.com",
          "Reply-To: sender@other.example",
          "Authentication-Results: mx.example; spf=fail",
        ]),
      ),
      metadata,
    );

    if (!result.ok) {
      throw new Error(result.error.code);
    }

    const ids = new Set(
      result.value.findings.map(
        (finding) => finding.id,
      ),
    );

    for (
      const id of result.value.risk.contributingFindingIds
    ) {
      expect(ids.has(id)).toBe(true);
    }

    for (
      const group of result.value.risk.correlationGroups
    ) {
      for (const id of group.findingIds) {
        expect(ids.has(id)).toBe(true);
      }
    }
  });
});