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

describe("Phase 4A conservative Microsoft coverage", () => {
  it("recognizes mailbox delivery without guessing proprietary codes", () => {
    const r = run("X-Microsoft-Antispam-Mailbox-Delivery: ucf:0;dest:I;");
    expect(r.entries[0]?.interpretation.status).toBe("unknown");
    expect(r.present).toBe(true);
  });
  it("does not promote untrusted compound values", () => {
    const r = run("X-Forefront-Antispam-Report-Untrusted: SCL:9;SFV:SPM;", "X-Microsoft-Antispam-Untrusted: BCL:9;");
    expect(r.entries).toHaveLength(2);
    expect(r.entries.every(e => e.interpretation.status === "unknown")).toBe(true);
    expect(r.scl).toBeNull();
    expect(r.trust.level).toBe("indeterminate");
  });
  it("recognizes documented enhanced filtering header names", () => {
    const r = run("X-MS-Exchange-SkipListedInternetSender: 192.0.2.1", "X-MS-Exchange-ExternalOriginalInternetSender: 192.0.2.2");
    expect(r.entries.every(e => e.interpretation.status === "documented")).toBe(true);
    expect(r.entries.map(e => e.headerIndex)).toEqual([1, 2]);
  });
  it("does not interpret empty enhanced filtering evidence", () => {
    expect(run("X-MS-Exchange-SkipListedInternetSender: ").entries[0]?.interpretation.status).toBe("unknown");
  });
  it("interprets documented IP verdicts", () => {
    for (const value of ["CAL", "NLI"]) expect(run(`X-Forefront-Antispam-Report: IPV:${value};`).entries[0]?.interpretation.status).toBe("documented");
  });
  it("keeps opaque Microsoft message info unchanged", () => {
    const r = run("X-Microsoft-Antispam-Message-Info: opaque-token");
    expect(r.entries[0]?.rawValue.trim()).toBe("opaque-token");
    expect(r.entries[0]?.interpretation.status).toBe("unknown");
  });
});


describe("Phase 4A increment 2", () => {
  it("interprets documented CAT categories", () => {
    for (const code of ["AMP", "BIMP", "BULK", "DIMP", "FTBP", "GIMP", "HPHSH", "HPHISH", "INTOS", "MALW", "OSPM", "PHSH", "SAP", "SPOOF", "UIMP"]) {
      expect(run(`X-Forefront-Antispam-Report: CAT:${code};`).entries[0]?.interpretation.status).toBe("documented");
    }
  });
  it("interprets safety indicators without elevating trust", () => {
    for (const code of ["9.19", "9.20", "9.25"]) {
      const r = run(`X-Forefront-Antispam-Report: SFTY:${code};`);
      expect(r.entries[0]?.interpretation.status).toBe("documented");
      expect(r.trust.level).toBe("indeterminate");
    }
  });
  it("preserves unknown and duplicate safety codes", () => {
    expect(run("X-Forefront-Antispam-Report: SFTY:9.99;").entries[0]?.interpretation.status).toBe("unknown");
    expect(run("X-Forefront-Antispam-Report: SFTY:9.25;SFTY:9.19;").entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
  it("recognizes the documented first contact request", () => {
    expect(run("X-MS-Exchange-EnableFirstContactSafetyTip: Enable").entries[0]?.interpretation.status).toBe("documented");
    expect(run("X-MS-Exchange-EnableFirstContactSafetyTip: other").entries[0]?.interpretation.status).toBe("unknown");
  });
  it("recognizes tenant identifier syntax without verifying ownership", () => {
    const r = run("X-MS-Exchange-CrossTenant-Id: 12345678-1234-1234-1234-123456789abc");
    expect(r.entries[0]?.key).toBe("TENANTID");
    expect(r.entries[0]?.interpretation.status).toBe("unknown");
    expect(run("X-MS-Exchange-CrossTenant-Id: invalid").entries[0]?.key).toBeNull();
  });
  it("recognizes observed latency syntax without verifying timing", () => {
    expect(run("X-MS-Exchange-Transport-EndToEndLatency: 00:00:04.7429130").entries[0]?.key).toBe("ENDTOENDLATENCY");
    expect(run("X-MS-Exchange-Transport-EndToEndLatency: 00:99:04").entries[0]?.key).toBeNull();
  });
  it("does not interpret safety or category codes in untrusted headers", () => {
    expect(run("X-Forefront-Antispam-Report-Untrusted: CAT:PHSH;SFTY:9.25;").entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
});

describe("Phase 4A increment 3", () => {
  it("extracts mailbox fields without interpreting them", () => {
    const r = run("X-Microsoft-Antispam-Mailbox-Delivery: ucf:0;dest:I;dest:J;");
    expect(r.entries.filter(e => e.key === "MAILBOX:dest").map(e => e.rawValue)).toEqual(["I", "J"]);
    expect(r.entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
  it("keeps malformed mailbox fields opaque", () => {
    expect(run("X-Microsoft-Antispam-Mailbox-Delivery: dest:I;broken").entries).toHaveLength(1);
  });
  it("extracts observed ATP tokens without assigning meanings", () => {
    const r = run("X-MS-Exchange-AtpMessageProperties: SA|SL");
    expect(r.entries.filter(e => e.key === "ATP_PROPERTY").map(e => e.rawValue)).toEqual(["SA", "SL"]);
    expect(r.entries.every(e => e.interpretation.status === "unknown")).toBe(true);
  });
  it("captures focused inbox metadata without asserting bypass", () => {
    const r = run("X-MS-Exchange-Organization-BypassFocusedInbox: true");
    expect(r.entries[1]?.key).toBe("FOCUSED_INBOX_BYPASS");
    expect(r.entries[1]?.interpretation.status).toBe("unknown");
  });
  it("recognizes the alternate untrusted spelling without interpreting it", () => {
    const r = run("X-Forefront-Antispam-ReportUntrusted: SCL:9;CAT:PHSH;");
    expect(r.present).toBe(true);
    expect(r.entries[0]?.interpretation.status).toBe("unknown");
    expect(r.scl).toBeNull();
  });
  it("rejects invalid tenant and latency syntax", () => {
    for (const h of ["X-MS-Exchange-CrossTenant-Id: 12345678-1234-1234-1234-123456789abz", "X-MS-Exchange-Transport-EndToEndLatency: 00:00:60", "X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.12345678"]) expect(run(h).entries[0]?.key).toBeNull();
  });
});
