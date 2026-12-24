import { describe, it, expect } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, metadataHeaderNames } from "../src";
import { raw, crlf } from "./helpers";
const run = (...lines: string[]) => {
  const result = analyzeEmailInput(raw(crlf(lines)), {reportId:"hg-1234567890123456",generatedAt:"2024-01-01T00:00:00Z"});
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
describe("metadata and vendor integration", () => {
  it("captures all registered metadata names without duplicates", () => {
    const names = metadataHeaderNames();
    expect(new Set(names).size).toBe(names.length);
    const report = run(...names.map(n => `${n}: example`));
    expect(report.metadata?.observations).toHaveLength(names.length);
    expect(report.metadata?.observations.every(o => o.trust.level === "indeterminate")).toBe(true);
  });
  it("preserves duplicate evidence and bounds values", () => {
    const report = run("List-Unsubscribe: <https://example.invalid/a>", "List-Unsubscribe: <mailto:a@example.invalid>", "X-Mailer: " + "a".repeat(2049));
    expect(report.metadata?.observations.map(o => o.status)).toEqual(["reported", "reported", "opaque"]);
    expect(report.metadata?.observations.map(o => o.evidence.headerIndex)).toEqual([0,1,2]);
  });
  it("rejects forged metadata evidence and rejects undisclosed omissions", () => {
    const report = run("X-Mailer: example");
    const {metadata, ...legacy} = report;
    expect(AnalysisReportSchema.safeParse(legacy).success).toBe(false);
    const observation = metadata?.observations[0];
    if (!observation) throw new Error("Missing metadata");
    expect(AnalysisReportSchema.safeParse({...report, metadata:{observations:[{...observation,value:"forged"}],limitations:[]}}).success).toBe(false);
  });
  it("correlates positive and conflicting vendor scans without additive risk", () => {
    const report = run("X-SES-Spam-Verdict: PASS", "X-SES-Spam-Verdict: FAIL", "X-SES-Virus-Verdict: FAIL");
    expect(report.findings.filter(f => f.ruleId === "DET-009")).toHaveLength(1);
    expect(report.findings.filter(f => f.ruleId === "DET-010")).toHaveLength(1);
    expect(report.risk.classification).toBe("low");
  });
  it("does not infer a verdict from numeric scores or compare different scan types", () => {
    const report = run("X-Spam-Score: 99", "X-SES-Spam-Verdict: PASS", "X-SES-Virus-Verdict: GRAY");
    expect(report.findings.some(f => f.ruleId === "DET-009" || f.ruleId === "DET-010")).toBe(false);
  });
});

describe("structured metadata", () => {
  it("extracts only syntactically valid reported IPs", () => {
    const report = run("X-Originating-IP: [192.0.2.1]", "X-Client-IP: 999.0.0.1");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{ip:"192.0.2.1"}, {}]);
  });
  it("extracts MIME tokens without interpreting attachments", () => {
    const report = run("Content-Type: Text/Plain; charset=utf-8", "Content-Disposition: attachment; filename=x", "MIME-Version: 1.0");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{mediaType:"text/plain",reportedCharset:"utf-8"},{disposition:"attachment",reportedFilenamePresent:"yes"},{version:"1.0"}]);
  });
  it("rejects a forged metadata category or extracted field", () => {
    const report = run("X-Originating-IP: 192.0.2.1");
    const o = report.metadata!.observations[0]!;
    for (const observation of [{...o, category:"mime"}, {...o, fields:{ip:"192.0.2.2"}}]) {
      expect(AnalysisReportSchema.safeParse({...report,metadata:{observations:[observation],limitations:[]}}).success).toBe(false);
    }
  });
});

describe("metadata hardening", () => {
  it("extracts bounded simple threading and list identifiers", () => {
    const report = run("References: <a@example.invalid> <b@example.invalid>", "List-ID: Example <list.example.invalid>", "Auto-Submitted: auto-replied");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([
      {identifierCount:"2",firstIdentifier:"<a@example.invalid>",lastIdentifier:"<b@example.invalid>"},
      {listIdentifier:"list.example.invalid"}, {reportedSubmission:"auto-replied"}]);
  });
  it("rejects upgrading opaque encoded metadata to reported", () => {
    const report = run("X-Mailer: =?UTF-8?Q?Example?=");
    const o = report.metadata!.observations[0]!;
    expect(o.status).toBe("opaque");
    expect(AnalysisReportSchema.safeParse({...report, metadata:{observations:[{...o,status:"reported",value:"=?UTF-8?Q?Example?="}],limitations:[]}}).success).toBe(false);
  });
  it("reports duplicate singleton metadata without increasing risk", () => {
    const report = run("MIME-Version: 1.0", "MIME-Version: 1.0");
    expect(report.findings.filter(f => f.ruleId === "DET-011")).toHaveLength(1);
    expect(report.risk.classification).toBe("informational");
  });
  it("recognizes missing HTTPS target without treating it as malicious", () => {
    const marker = "List-Unsubscribe-Post: List-Unsubscribe=One-Click";
    expect(run(marker).findings.some(f => f.ruleId === "DET-012")).toBe(true);
    expect(run(marker, "List-Unsubscribe: <https://example.invalid/u>").findings.some(f => f.ruleId === "DET-012")).toBe(false);
  });
});


describe("cross-header detection and report integrity", () => {
  it("reports opposing explicit spam verdicts without escalating risk", () => {
    const report = run("X-Spam-Flag: YES", "X-Spam-Status: No, score=0 required=5");
    expect(report.findings.filter(f => f.ruleId === "DET-013")).toHaveLength(1);
    expect(report.risk.classification).toBe("low");
    expect(run("X-Spam-Flag: YES", "X-Spam-Score: 0").findings.some(f => f.ruleId === "DET-013")).toBe(false);
  });
  it("reports bidi controls without claiming malicious intent", () => {
    const report = run("Subject: example\u202eabc");
    expect(report.findings.find(f => f.ruleId === "DET-014")?.severity).toBe("informational");
    expect(run("Subject: ordinary text").findings.some(f => f.ruleId === "DET-014")).toBe(false);
  });
  it("rejects forged or repeated finding evidence", () => {
    const report = run("X-Spam-Flag: YES");
    const finding = report.findings.find(f => f.ruleId === "DET-009")!;
    expect(finding).toBeDefined();
    const ref = finding.evidence[0]!;
    for (const evidence of [[{...ref, rawValue:"forged"}], [ref, ref]]) {
      expect(AnalysisReportSchema.safeParse({...report, findings: [{...finding, evidence}]}).success).toBe(false);
    }
  });
});


describe("delivery and language metadata", () => {
  it("extracts simple reported DSN recipients without asserting delivery", () => {
    const report = run("Final-Recipient: rfc822; user@example.invalid", "Original-Recipient: unknown; user@example.invalid");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{addressType:"rfc822",reportedRecipient:"user@example.invalid"}, {}]);
  });
  it("extracts bounded language tag lists without inferring sender identity", () => {
    expect(run("Content-Language: en-US, fr").metadata?.observations[0]?.fields).toEqual({reportedLanguages:"en-US, fr"});
    expect(run("Content-Language: en,,fr").metadata?.observations[0]?.fields).toEqual({});
    expect(run("Content-Language: " + Array(33).fill("en").join(",")).metadata?.observations[0]?.fields).toEqual({});
  });
});

 describe("additional reported metadata", () => {
  it("extracts simple envelope mailboxes without claiming delivery", () => {
    const report = run("Delivered-To: <a@example.invalid>", "X-Original-To: b@example.invalid", "Envelope-To: a@example.invalid, b@example.invalid");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{reportedMailbox:"a@example.invalid"},{reportedMailbox:"b@example.invalid"},{}]);
  });
  it("extracts list URI schemes without opening or validating targets", () => {
    const report = run("List-Unsubscribe: <https://example.invalid/a>, <mailto:a@example.invalid>", "List-Post: NO", "List-Help: <not-a-uri>");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{targetCount:"2",reportedSchemes:"https, mailto"},{reportedPosting:"disabled"},{}]);
  });
  it("bounds list targets and rejects incomplete syntax", () => {
    const report = run("List-Unsubscribe: " + Array(33).fill("<https://e.invalid>").join(", "), "List-Help: <https://e.invalid> trailing");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{},{}]);
  });
});


describe("cross-header consistency hardening", () => {
  it("does not accept a malformed list as a recognized one-click target", () => {
    const marker = "List-Unsubscribe-Post: List-Unsubscribe=One-Click";
    expect(run(marker, "List-Unsubscribe: <https://example.invalid/u> trailing").findings.some(f => f.ruleId === "DET-012")).toBe(true);
    expect(run(marker, "List-Unsubscribe: <mailto:a@example.invalid>, <https://example.invalid/u>").findings.some(f => f.ruleId === "DET-012")).toBe(false);
  });
  it("reports explicit self-references with distinct evidence", () => {
    const report = run("Message-ID: <a@example.invalid>", "References: <b@example.invalid> <a@example.invalid>");
    const finding = report.findings.find(f => f.ruleId === "DET-015");
    expect(finding?.severity).toBe("informational");
    expect(finding?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
  it("avoids self-reference findings for ambiguous or malformed identifiers", () => {
    expect(run("Message-ID: <a@example.invalid>", "Message-ID: <b@example.invalid>", "References: <a@example.invalid>").findings.some(f => f.ruleId === "DET-015")).toBe(false);
    expect(run("Message-ID: <a@example.invalid>", "References: <a@example.invalid> trailing").findings.some(f => f.ruleId === "DET-015")).toBe(false);
  });
});

 describe("notification metadata", () => {
  it("extracts a simple reported notification mailbox without asserting a receipt", () => {
    const report = run("Return-Receipt-To: <a@example.invalid>", "Disposition-Notification-To: b@example.invalid");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{reportedNotificationMailbox:"a@example.invalid"},{reportedNotificationMailbox:"b@example.invalid"}]);
  });
  it("leaves unsupported notification address lists opaque to structured extraction", () => {
    const report = run("Disposition-Notification-To: a@example.invalid, b@example.invalid");
    expect(report.metadata?.observations[0]?.fields).toEqual({});
  });
});


describe("metadata report compatibility", () => {
  it("accepts equivalent extracted fields in a different property order", () => {
    const report = run("Final-Recipient: rfc822; a@example.invalid");
    const o = report.metadata!.observations[0]!;
    const metadata = {...report.metadata!, observations: [{...o, fields: {reportedRecipient: "a@example.invalid", addressType: "rfc822"}}]};
    expect(AnalysisReportSchema.safeParse({...report, metadata}).success).toBe(true);
  });
  it("rejects erased extraction for a supported header", () => {
    const report = run("Disposition-Notification-To: a@example.invalid");
    const o = report.metadata!.observations[0]!;
    const metadata = {...report.metadata!, observations: [{...o, fields: {}}]};
    expect(AnalysisReportSchema.safeParse({...report, metadata}).success).toBe(false);
  });
  it("rejects fabricated, partial and opaque extracted fields", () => {
    const report = run("Final-Recipient: rfc822; a@example.invalid");
    const o = report.metadata!.observations[0]!;
    for (const fields of [{addressType: "rfc822"}, {addressType: "rfc822", reportedRecipient: "forged@example.invalid"}, {addressType: "rfc822", reportedRecipient: "a@example.invalid", extra: "forged"}]) {
      const metadata = {...report.metadata!, observations: [{...o, fields}]};
      expect(AnalysisReportSchema.safeParse({...report, metadata}).success).toBe(false);
    }
    const opaque = run("X-Mailer: =?UTF-8?Q?Example?=");
    const observation = opaque.metadata!.observations[0]!;
    expect(AnalysisReportSchema.safeParse({...opaque, metadata: {...opaque.metadata!, observations: [{...observation, fields: {extra: "forged"}}]}}).success).toBe(false);
  });
});


describe("metadata resource and list consistency boundaries", () => {
  it("reports repeated list headers with distinct evidence and informational severity", () => {
    const report = run("List-Unsubscribe: <https://example.invalid/a>", "List-Unsubscribe: <https://example.invalid/b>");
    const findings = report.findings.filter(f => f.ruleId === "DET-011");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("informational");
    expect(findings[0]?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
  it("does not confuse multiple targets in one list header with repeated headers", () => {
    const report = run("List-Unsubscribe: <https://example.invalid/a>, <mailto:a@example.invalid>");
    expect(report.findings.some(f => f.ruleId === "DET-011")).toBe(false);
  });
  it("bounds metadata observations and discloses header-count exhaustion", () => {
    const report = run(...Array.from({length: 1001}, (_, i) => `X-Mailer: client-${i}`));
    expect(report.metadata?.observations).toHaveLength(1000);
    expect(report.metadata?.observations.at(-1)?.evidence.headerIndex).toBe(999);
    expect(report.metadata?.limitations.some(l => l.includes("incomplete"))).toBe(true);
  });
  it("suppresses missing unsubscribe target inference when header count is exhausted", () => {
    const report = run("List-Unsubscribe-Post: List-Unsubscribe=One-Click", ...Array.from({ length: 999 }, () => "X-Mailer: example"), "List-Unsubscribe: <https://example.invalid/a>");
    expect(report.findings.some(f => f.ruleId === "DET-012")).toBe(false);
  });
});


describe("reported infrastructure consistency", () => {
  it("extracts conservative host and HELO syntax", () => {
    const report = run("X-Originating-Host: Mail.Example.invalid", "X-Helo: [IPv6:2001:db8::1]", "X-Helo: invalid host");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([{reportedHost:"mail.example.invalid"},{ip:"2001:db8::1"},{}]);
  });
  it("reports distinct IPv4 assertions in the same header namespace", () => {
    const report = run("X-Originating-IP: [192.0.2.1]", "X-Originating-IP: 192.0.2.2");
    const finding = report.findings.find(f => f.ruleId === "DET-016");
    expect(finding?.severity).toBe("informational");
    expect(finding?.evidence.map(e => e.headerIndex)).toEqual([0,1]);
  });
  it("does not conflate header namespaces, malformed IPs or IPv6 representations", () => {
    const report = run("X-Originating-IP: 192.0.2.1", "X-Client-IP: 192.0.2.2", "X-Originating-IP: 999.0.0.1", "X-Sender-IP: 2001:db8::1", "X-Sender-IP: 2001:0db8::1");
    expect(report.findings.some(f => f.ruleId === "DET-016")).toBe(false);
  });
});


describe("IPv6 comparison boundaries", () => {
  it("does not flag equivalent compressed and expanded IPv6 addresses", () => {
    const report = run("X-Originating-IP: 2001:db8::1", "X-Originating-IP: 2001:0DB8:0:0:0:0:0:1");
    expect(report.findings.some(f => f.ruleId === "DET-017")).toBe(false);
  });
  it("does not flag equivalent embedded IPv4 representations", () => {
    const report = run("X-Originating-IP: ::ffff:192.0.2.1", "X-Originating-IP: ::ffff:c000:201");
    expect(report.findings.some(f => f.ruleId === "DET-017")).toBe(false);
  });
  it("reports distinct IPv6 assertions with original evidence", () => {
    const report = run("X-Originating-IP: 2001:db8::1", "X-Originating-IP: 2001:db8::2");
    const finding = report.findings.find(f => f.ruleId === "DET-017");
    expect(finding?.severity).toBe("informational");
    expect(finding?.evidence.map(e => e.headerIndex)).toEqual([0,1]);
  });
});


describe("risk report consistency", () => {
  it("rejects a classification inconsistent with the findings", () => {
    const report = run("X-SES-Spam-Verdict: FAIL");
    expect(AnalysisReportSchema.safeParse({...report, risk: {...report.risk, classification: "critical"}}).success).toBe(false);
  });
  it("rejects fabricated or repeated contributor IDs", () => {
    const report = run("X-SES-Spam-Verdict: FAIL");
    const ids = report.risk.contributingFindingIds;
    expect(ids.length).toBeGreaterThan(0);
    for (const contributingFindingIds of [["F-99999"], [...ids, ids[0]!], []]) {
      expect(AnalysisReportSchema.safeParse({...report, risk: {...report.risk, contributingFindingIds}}).success).toBe(false);
    }
  });
  it("rejects duplicate finding IDs and forged correlation membership", () => {
    const report = run("X-SES-Spam-Verdict: FAIL");
    const finding = report.findings[0]!;
    expect(AnalysisReportSchema.safeParse({...report, findings: [...report.findings, finding]}).success).toBe(false);
    const correlationGroups = report.risk.correlationGroups.map(g => ({...g, findingIds: ["F-99999"]}));
    expect(AnalysisReportSchema.safeParse({...report, risk: {...report.risk, correlationGroups}}).success).toBe(false);
  });
  it("accepts a generated report with reordered correlation groups", () => {
    const report = run("X-SES-Spam-Verdict: FAIL", "List-Unsubscribe-Post: List-Unsubscribe=One-Click");
    expect(report.risk.correlationGroups.length).toBeGreaterThan(1);
    expect(AnalysisReportSchema.safeParse({...report, risk: {...report.risk, correlationGroups: [...report.risk.correlationGroups].reverse()}}).success).toBe(true);
  });
});


describe("parsed evidence integrity", () => {
  it("rejects duplicate or displaced header indices", () => {
    const report = run("X-Mailer: example", "X-Mailer: other");
    const headers = report.parsed.headers.map(h => ({...h, index: 0}));
    expect(AnalysisReportSchema.safeParse({...report, parsed: {...report.parsed, headers}}).success).toBe(false);
  });
  it("rejects forged normalized names and unfolded values", () => {
    const report = run("X-Mailer: example");
    for (const patch of [{normalizedName: "from"}, {unfoldedValue: "forged"}]) {
      const headers = report.parsed.headers.map(h => ({...h, ...patch}));
      expect(AnalysisReportSchema.safeParse({...report, parsed: {...report.parsed, headers}}).success).toBe(false);
    }
  });
  it("rejects incorrect header lookup indices", () => {
    const report = run("X-Mailer: example", "X-Mailer: other");
    for (const headerIndexByName of [{"x-mailer": [1,0]}, {"x-mailer": [0]}, {"x-mailer": [0,1], "from": [0]}]) {
      expect(AnalysisReportSchema.safeParse({...report, parsed: {...report.parsed, headerIndexByName}}).success).toBe(false);
    }
  });
  it("rejects unsupported risk confidence upgrades", () => {
    const report = run("X-SES-Spam-Verdict: FAIL");
    expect(AnalysisReportSchema.safeParse({...report, risk: {...report.risk, confidence: "high"}}).success).toBe(false);
  });
});


describe("additional transport metadata", () => {
  it("extracts reported precedence without assigning a verdict", () => {
    expect(run("Precedence: Bulk", "Precedence: list extra").metadata?.observations.map(o => o.fields)).toEqual([{reportedPrecedence:"bulk"}, {}]);
  });
  it("distinguishes null and simple reported reverse paths", () => {
    expect(run("Return-Path: <>", "Return-Path: <a@example.invalid>", "Return-Path: a@example.invalid", "Return-Path: <a@bad..invalid>").metadata?.observations.map(o => o.fields)).toEqual([{reportedReversePath:"null"}, {reportedReversePath:"a@example.invalid"}, {}, {}]);
  });
});


describe("MIME charset metadata", () => {
  it("extracts quoted charset without treating quoted semicolons as delimiters", () => {
    expect(run('Content-Type: text/plain; name="a;b"; charset="UTF-8"').metadata?.observations[0]?.fields).toEqual({mediaType:"text/plain",reportedCharset:"utf-8"});
  });
  it("suppresses ambiguous or malformed parameter extraction", () => {
    for (const value of ['text/plain; charset=utf-8; CHARSET=ascii', 'text/plain; charset="utf-8', 'text/plain; charset=utf-8; broken']) {
      expect(run(`Content-Type: ${value}`).metadata?.observations[0]?.fields).toEqual({mediaType:"text/plain"});
    }
  });
  it("rejects missing or forged charset", () => {
    const report = run("Content-Type: text/plain; charset=utf-8");
    const observation = report.metadata!.observations[0]!;
    for (const [fields, valid] of [[{mediaType:"text/plain"}, false], [{mediaType:"text/plain",reportedCharset:"ascii"}, false]] as const) {
      expect(AnalysisReportSchema.safeParse({...report, metadata:{...report.metadata, observations:[{...observation,fields}]}}).success).toBe(valid);
    }
  });
});


describe("MIME declaration presence", () => {
  it("reports a syntactically plausible multipart boundary without exposing its value", () => {
    expect(run('Content-Type: multipart/mixed; boundary="a b"').metadata?.observations[0]?.fields).toEqual({mediaType:"multipart/mixed",reportedBoundaryPresent:"yes"});
  });
  it("does not report invalid or ambiguous boundaries", () => {
    for (const value of ['multipart/mixed; boundary="a "', 'multipart/mixed; boundary=""', 'multipart/mixed; boundary=a; boundary=b', 'text/plain; boundary=a']) {
      const fields = run(`Content-Type: ${value}`).metadata?.observations[0]?.fields;
      expect(fields?.reportedBoundaryPresent).toBeUndefined();
    }
  });
  it("reports filename presence without extracting a path", () => {
    expect(run('Content-Disposition: attachment; filename="../../a.txt"').metadata?.observations[0]?.fields).toEqual({disposition:"attachment",reportedFilenamePresent:"yes"});
    expect(run('Content-Disposition: attachment; filename=""').metadata?.observations[0]?.fields).toEqual({disposition:"attachment"});
  });
  it("rejects missing or forged parameter presence", () => {
    const report = run('Content-Disposition: attachment; filename=a.txt');
    const observation = report.metadata!.observations[0]!;
    for (const [fields, valid] of [[{disposition:"attachment"}, false], [{disposition:"attachment",reportedFilenamePresent:"no"}, false], [{reportedFilenamePresent:"yes"}, false]] as const) {
      expect(AnalysisReportSchema.safeParse({...report, metadata:{...report.metadata, observations:[{...observation,fields}]}}).success).toBe(valid);
    }
  });
});


describe("Phase 4C remaining metadata", () => {
  it("labels free-form client and descriptive claims without identifying a product", () => {
    const report = run("X-Mailer: Example/1.0", "User-Agent: Example (test)", "Thread-Topic: Example topic", "Content-Description: Example description");
    expect(report.metadata?.observations.map(o => o.fields)).toEqual([
      {reportedClientText:"Example/1.0"}, {reportedClientText:"Example (test)"},
      {reportedThreadTopic:"Example topic"}, {reportedDescription:"Example description"}]);
    expect(report.metadata?.observations.every(o => o.trust.level === "indeterminate")).toBe(true);
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
  it("recognizes only canonical base64 syntax in thread indices", () => {
    expect(run("Thread-Index: YQ==", "Thread-Index: YWI=", "Thread-Index: YR==", "Thread-Index: YQ=", "Thread-Index: !!!").metadata?.observations.map(o => o.fields)).toEqual([
      {reportedIndexEncoding:"base64"}, {reportedIndexEncoding:"base64"}, {}, {}, {}]);
  });
  it("keeps encoded or oversized free-form claims opaque", () => {
    expect(run("Thread-Topic: =?UTF-8?B?YQ==?=", "Content-Description: " + "x".repeat(2049)).metadata?.observations.map(o => o.status)).toEqual(["opaque", "opaque"]);
  });
  it("rejects forged client claims and erased fields", () => {
    const report = run("X-Mailer: Example");
    const observation = report.metadata!.observations[0]!;
    for (const [fields, valid] of [[{}, false], [{reportedClientText:"Other"}, false]] as const) {
      expect(AnalysisReportSchema.safeParse({...report, metadata:{...report.metadata, observations:[{...observation,fields}]}}).success).toBe(valid);
    }
  });
});

 describe("advanced structural consistency", () => {
  it("reports distinct hostnames within one namespace", () => {
    const report = run("X-Originating-Host: a.example.invalid", "X-Originating-Host: b.example.invalid");
    expect(report.findings.find(f => f.ruleId === "DET-018")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
    expect(report.risk.classification).toBe("informational");
  });
  it("does not compare different hostname namespaces or case variants", () => {
    expect(run("X-Originating-Host: A.example.invalid", "X-Originating-Host: a.example.invalid", "X-Helo: b.example.invalid").findings.some(f => f.ruleId === "DET-018")).toBe(false);
  });
  it("reports repeated identical singleton fields without escalating risk", () => {
    const report = run("Subject: hello", "Subject: hello");
    expect(report.findings.find(f => f.ruleId === "DET-019")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
    expect(report.risk.classification).toBe("informational");
  });
  it("does not treat repeatable trace fields as singleton fields", () => {
    expect(run("Received: from a", "Received: from b").findings.some(f => f.ruleId === "DET-019")).toBe(false);
  });
  it("excludes repeated Return-Path trace fields from singleton detection", () => {
    const report = run("Return-Path: <a@example.invalid>", "Received: from a", "Return-Path: <b@example.invalid>", "Received: from b");
    expect(report.findings.some(f => f.ruleId === "DET-019")).toBe(false);
  });
  it("still detects repeated singleton identity fields alongside trace fields", () => {
    const report = run("Return-Path: <a@example.invalid>", "From: a@example.invalid", "From: b@example.invalid");
    expect(report.findings.filter(f => f.ruleId === "DET-019").map(f => f.evidence.map(e => e.headerIndex))).toEqual([[1, 2]]);
  });
  it("reports opposing DMARC assertions for the same reported identity", () => {
    const report = run("Authentication-Results: mx.example.invalid; dmarc=pass header.from=example.invalid", "Authentication-Results: mx.example.invalid; dmarc=fail header.from=example.invalid");
    expect(report.findings.find(f => f.ruleId === "DET-020")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
  it("does not compare DMARC assertions from different reporters", () => {
    expect(run("Authentication-Results: a.example.invalid; dmarc=pass header.from=example.invalid", "Authentication-Results: b.example.invalid; dmarc=fail header.from=example.invalid").findings.some(f => f.ruleId === "DET-020")).toBe(false);
  });
});

describe("additional conservative detection", () => {
  it("compares explicit spam verdicts across vendors", () => {
    const report = run("X-Spam-Flag: YES", "X-SES-Spam-Verdict: PASS");
    expect(report.findings.find(f => f.ruleId === "DET-021")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
  it("does not compare spam with virus or inconclusive scans", () => {
    expect(run("X-Spam-Flag: YES", "X-SES-Virus-Verdict: PASS", "X-SES-Spam-Verdict: GRAY").findings.some(f => f.ruleId === "DET-021")).toBe(false);
  });
  it("reports opposing AMP results", () => {
    expect(run("X-AMP-Result: clean", "X-AMP-Result: malicious").findings.find(f => f.ruleId === "DET-022")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
  it("does not treat unscannable AMP results as clean", () => {
    expect(run("X-AMP-Result: unscannable", "X-AMP-Result: malicious").findings.some(f => f.ruleId === "DET-022")).toBe(false);
  });
  it("reports invisible spacing controls with original evidence", () => {
    const report = run("Subject: pay\u200bment");
    expect(report.findings.find(f => f.ruleId === "DET-023")?.evidence.map(e => e.headerIndex)).toEqual([0]);
  });
  it("does not flag ordinary multilingual text or joiners", () => {
    expect(run("Subject: فارسی\u200c متن").findings.some(f => f.ruleId === "DET-023")).toBe(false);
  });
});

 describe("same-domain mailbox display consistency", () => {
  it("reports distinct local parts with original evidence", () => {
    const report = run('From: "billing@example.com" <sales@example.com>');
    const findings = report.findings.filter(f => f.ruleId === "DET-024");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("informational");
    expect(findings[0]?.evidence[0]?.headerIndex).toBe(0);
  });
  it("excludes case-only differences and ordinary display names", () => {
    for (const line of ['From: "Sales@EXAMPLE.COM" <sales@example.com>', 'From: Sales Team <sales@example.com>']) {
      expect(run(line).findings.some(f => f.ruleId === "DET-024")).toBe(false);
    }
  });
  it("does not duplicate cross-domain detection or compare ambiguous From headers", () => {
    expect(run('From: "billing@other.com" <sales@example.com>').findings.some(f => f.ruleId === "DET-024")).toBe(false);
    expect(run('From: "billing@example.com" <sales@example.com>', 'From: other@example.com').findings.some(f => f.ruleId === "DET-024")).toBe(false);
  });
});


describe("reported Exchange threat categories", () => {
  it("reports documented phishing categories with original evidence", () => {
    const report = run("X-Forefront-Antispam-Report: CAT:PHSH;");
    const finding = report.findings.find(f => f.ruleId === "DET-025");
    expect(finding?.evidence.map(e => e.headerIndex)).toEqual([0]);
    expect(finding?.severity).toBe("low");
    expect(finding?.confidence).toBe("low");
    expect(report.risk.classification).toBe("low");
  });
  it("does not interpret unknown, nonspam or untrusted namespace categories", () => {
    const report = run("X-Forefront-Antispam-Report: CAT:NONE;", "X-Forefront-Antispam-Report: CAT:UNKNOWN;", "X-Forefront-Antispam-Report-Untrusted: CAT:PHSH;");
    expect(report.findings.some(f => f.ruleId === "DET-025")).toBe(false);
  });
  it("aggregates multiple reported threat categories without duplicate findings", () => {
    const report = run("X-Forefront-Antispam-Report: CAT:PHSH;", "X-Forefront-Antispam-Report: CAT:MALW;");
    const findings = report.findings.filter(f => f.ruleId === "DET-025");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
  });
});

 describe("Phase 4D adversarial acceptance", () => {
  it("bounds aggregated threat evidence and retains original references", () => {
    const report = run(...Array.from({length: 80}, () => "X-Forefront-Antispam-Report: CAT:PHSH;"));
    const finding = report.findings.find(f => f.ruleId === "DET-025");
    expect(finding).toBeDefined();
    expect(finding!.evidence.length).toBeGreaterThan(0);
    expect(finding!.evidence.length).toBeLessThanOrEqual(50);
    expect(new Set(finding!.evidence.map(e => e.headerIndex)).size).toBe(finding!.evidence.length);
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
  it("does not escalate repeated low-severity threat assertions", () => {
    const report = run(...Array.from({length: 20}, () => "X-Forefront-Antispam-Report: CAT:PHSH;"));
    expect(report.risk.classification).toBe("low");
    expect(report.risk.contributingFindingIds).toHaveLength(1);
  });
  it("does not treat a negative spam or virus scan as a negative phishing verdict", () => {
    const report = run("X-Forefront-Antispam-Report: CAT:PHSH;", "X-SES-Spam-Verdict: PASS", "X-SES-Virus-Verdict: PASS");
    expect(report.findings.some(f => f.ruleId === "DET-025")).toBe(true);
    expect(report.findings.some(f => ["DET-010", "DET-021", "DET-022"].includes(f.ruleId))).toBe(false);
  });
  it("keeps correlated positive scans from escalating through repetition", () => {
    const single = run("X-SES-Spam-Verdict: FAIL");
    const repeated = run(...Array.from({length: 20}, () => "X-SES-Spam-Verdict: FAIL"));
    expect(repeated.risk.classification).toBe(single.risk.classification);
    expect(repeated.risk.contributingFindingIds.length).toBe(single.risk.contributingFindingIds.length);
  });
});


describe("reported SPF consistency", () => {
  it("reports opposing SPF assertions with original evidence", () => {
    const report = run("Authentication-Results: mx.example.invalid; spf=pass smtp.mailfrom=example.invalid", "Authentication-Results: mx.example.invalid; spf=fail smtp.mailfrom=example.invalid");
    const finding = report.findings.find(f => f.ruleId === "DET-026");
    expect(finding?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
    expect(finding?.severity).toBe("informational");
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
  it("does not compare distinct reporters or envelope domains", () => {
    const first = "Authentication-Results: mx.example.invalid; spf=pass smtp.mailfrom=example.invalid";
    for (const other of ["Authentication-Results: other.example.invalid; spf=fail smtp.mailfrom=example.invalid", "Authentication-Results: mx.example.invalid; spf=fail smtp.mailfrom=other.invalid", "Authentication-Results: mx.example.invalid; spf=fail smtp.helo=example.invalid", "Authentication-Results: mx.example.invalid; spf=softfail smtp.mailfrom=example.invalid"]) {
      expect(run(first, other).findings.some(f => f.ruleId === "DET-026")).toBe(false);
    }
  });
  it("aggregates repeated opposing SPF assertions per identity", () => {
    const report = run(...Array.from({length: 10}, () => "Authentication-Results: mx.example.invalid; spf=pass smtp.mailfrom=example.invalid"), ...Array.from({length: 10}, () => "Authentication-Results: mx.example.invalid; spf=fail smtp.mailfrom=example.invalid"));
    expect(report.findings.filter(f => f.ruleId === "DET-026")).toHaveLength(1);
  });
});

describe("Phase 4D signature and malware consistency", () => {
  const dkim = (result: string, props = "header.d=example.invalid header.s=selector header.b=AbCd1234") => `Authentication-Results: mx.example.invalid; dkim=${result} ${props}`;
  it("reports opposing DKIM assertions with matching signature prefixes", () => {
    const report = run(dkim("pass"), dkim("fail"));
    expect(report.findings.find(f => f.ruleId === "DET-027")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
  it("does not compare distinct or absent signature prefixes or selectors", () => {
    for (const props of ["header.d=example.invalid header.s=selector", "header.d=example.invalid header.s=selector header.b=abcd1234", "header.d=example.invalid header.s=other header.b=AbCd1234"]) {
      expect(run(dkim("pass"), dkim("fail", props)).findings.some(f => f.ruleId === "DET-027")).toBe(false);
    }
  });
  it("aggregates repeated DKIM conflicts", () => {
    expect(run(dkim("pass"), dkim("fail"), dkim("fail")).findings.filter(f => f.ruleId === "DET-027")).toHaveLength(1);
  });
  it("reports opposing explicit malware scan results with evidence", () => {
    const report = run("X-SES-Virus-Verdict: PASS", "X-AMP-Result: malicious");
    expect(report.findings.find(f => f.ruleId === "DET-028")?.evidence.map(e => e.headerIndex)).toEqual([0, 1]);
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
  it("excludes spam, inconclusive and agreeing malware results", () => {
    for (const lines of [["X-SES-Spam-Verdict: PASS", "X-AMP-Result: malicious"], ["X-SES-Virus-Verdict: GRAY", "X-AMP-Result: malicious"], ["X-SES-Virus-Verdict: FAIL", "X-AMP-Result: malicious"], ["X-SES-Virus-Verdict: FAIL", "X-AMP-Result: unscannable"]]) {
      expect(run(...lines).findings.some(f => f.ruleId === "DET-028")).toBe(false);
    }
  });
});

describe("Phase 4E offline report integrity", () => {
  const sample = () => run("Received: from a.example by b.example", "Authentication-Results: b.example; spf=pass smtp.mailfrom=a.example", "X-Forefront-Antispam-Report: SCL:1;");
  it("rejects forged authentication evidence and reporter references", () => {
    const report = sample();
    const finding = report.authentication[0]!;
    expect(AnalysisReportSchema.safeParse({...report, authentication: [{...finding, evidence: [{...finding.evidence[0]!, rawValue: "forged"}]}]}).success).toBe(false);
    expect(AnalysisReportSchema.safeParse({...report, authentication: [{...finding, reportedBy: {...finding.reportedBy!, headerIndex: 0}}]}).success).toBe(false);
  });
  it("rejects forged routing evidence and repeated hops", () => {
    const report = sample();
    const hop = report.routing[0]!;
    expect(AnalysisReportSchema.safeParse({...report, routing: [{...hop, rawValue: "forged"}]}).success).toBe(false);
    expect(AnalysisReportSchema.safeParse({...report, routing: [hop, {...hop, hopIndex: 1}]}).success).toBe(false);
  });
  it("rejects unsupported trust upgrades across offline analyzers", () => {
    const report = sample();
    const trust = {level: "trusted-boundary", basis: "forged"};
    expect(AnalysisReportSchema.safeParse({...report, authentication: report.authentication.map(f => ({...f, trust}))}).success).toBe(false);
    expect(AnalysisReportSchema.safeParse({...report, routing: report.routing.map(h => ({...h, trust}))}).success).toBe(false);
    expect(AnalysisReportSchema.safeParse({...report, exchange: {...report.exchange, trust}}).success).toBe(false);
    expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
  });
});

it("grounds reverse-polarity malware scan disagreement without escalating risk", () => {
  const report = run("X-SES-Virus-Verdict: FAIL", "X-AMP-Result: clean");
  const findings = report.findings.filter(f => f.ruleId === "DET-028");
  expect(findings).toHaveLength(1);
  expect(findings[0]).toMatchObject({ severity: "informational", confidence: "low", evidence: [{ headerIndex: 0 }, { headerIndex: 1 }] });
  expect(AnalysisReportSchema.safeParse(report).success).toBe(true);
});


it("rejects missing metadata fields and reordered observations", () => {
  const report = run("X-Originating-IP: 192.0.2.1", "X-Mailer: Example");
  const metadata = report.metadata!;
  const observations = metadata.observations.map(o => ({ ...o, fields: undefined }));
  expect(AnalysisReportSchema.safeParse({ ...report, metadata: { ...metadata, observations } }).success).toBe(false);
  expect(AnalysisReportSchema.safeParse({ ...report, metadata: { ...metadata, observations: [...metadata.observations].reverse() } }).success).toBe(false);
});
