import { describe, expect, it } from "vitest";

import {
  analyzeExchange,
  ExchangeAnalysisSchema,
  parseEmailInput,
  LIMITS,
} from "../src";

import { raw, crlf } from "./helpers";

function run(...headers: string[]) {
  const parsed = parseEmailInput(
    raw(
      crlf([
        "From: sender@example.com",
        ...headers,
      ]),
    ),
  );

  if (!parsed.ok) {
    throw new Error(parsed.error.code);
  }

  const result = analyzeExchange(parsed.value);

  expect(
    ExchangeAnalysisSchema.safeParse(result).success,
  ).toBe(true);

  return result;
}

describe("Exchange analyzer", () => {
  it("handles absent Microsoft headers", () => {
    const result = run();

    expect(result.present).toBe(false);
    expect(result.entries).toEqual([]);
    expect(result.scl).toBeNull();
    expect(result.pcl).toBeNull();
  });

  it("preserves reported singleton evidence", () => {
    const result = run(
      "X-MS-Exchange-Organization-SCL: 5",
    );

    expect(result.present).toBe(true);
    expect(result.scl?.key).toBe("SCL");
    expect(result.scl?.signalKind).toBe("spam");
    expect(result.scl?.rawValue.trim()).toBe("5");
    expect(result.scl?.headerIndex).toBe(1);
  });

  it("does not guess undocumented values", () => {
    const result = run(
      "X-MS-Exchange-Organization-SCL: 999",
    );

    expect(result.scl?.interpretation.status)
      .toBe("unknown");
  });

  it("does not establish trust from AuthAs", () => {
    const result = run(
      "X-MS-Exchange-Organization-AuthAs: Internal",
    );

    expect(result.trust.level)
      .toBe("indeterminate");

    expect(result.authAs?.interpretation.status)
      .toBe("unknown");
  });

  it("does not select conflicting singleton values", () => {
    const result = run(
      "X-MS-Exchange-Organization-SCL: 1",
      "X-MS-Exchange-Organization-SCL: 9",
    );

    expect(result.scl).toBeNull();
    expect(result.entries).toHaveLength(2);
  });

  it("preserves unknown compound tags", () => {
    const result = run(
      "X-Forefront-Antispam-Report: XYZ:unknown; SCL:9;",
    );

    expect(result.entries[0]?.interpretation.status)
      .toBe("unknown");
  });

  it("suppresses incomplete singleton interpretation", () => {
    const result = run(
      "X-MS-Exchange-Organization-SCL: " +
        "9".repeat(
          LIMITS.MAX_HEADER_VALUE_CHARS + 1,
        ),
    );

    expect(result.scl).toBeNull();
  });

  it("bounds Exchange entries and notes", () => {
    const result = run(
      ...Array.from(
        { length: LIMITS.MAX_HEADER_COUNT + 1 },
        () => "X-MS-Exchange-Organization-SCL: 5",
      ),
    );

    expect(result.entries.length)
      .toBeLessThanOrEqual(
        LIMITS.MAX_HEADER_COUNT,
      );

    expect(result.notes.length)
      .toBeLessThanOrEqual(50);
  });
});
 describe("Documented Exchange mappings", () => {
  it("interprets documented example fields without establishing trust", () => {
    const result = run("X-Forefront-Antispam-Report: CTRY:;LANG:hr;SCL:1;SRV:;IPV:NLI;SFV:NSPM;PTR:;SFTY:;");
    expect(result.entries.find(e => e.key === "SCL")?.interpretation.status).toBe("documented");
    expect(result.entries.find(e => e.key === "SFV")?.interpretation.status).toBe("documented");
    expect(result.trust.level).toBe("indeterminate");
  });
  it("interprets BCL only in its documented compound header", () => {
    expect(run("X-Microsoft-Antispam: BCL:7;").entries[0]?.interpretation.status).toBe("documented");
    expect(run("X-Forefront-Antispam-Report: BCL:7;").entries[0]?.interpretation.status).toBe("unknown");
  });
  it("does not interpret duplicate tags", () => {
    expect(run("X-Forefront-Antispam-Report: SCL:1;SCL:9;").entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
  it("does not interpret malformed compound headers", () => {
    expect(run("X-Forefront-Antispam-Report: SCL:9;broken").entries[0]?.interpretation.status).toBe("unknown");
  });
});
