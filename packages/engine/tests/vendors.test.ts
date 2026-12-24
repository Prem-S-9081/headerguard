import { describe, expect, it } from "vitest";
import { vendorHeaderNames, analyzeVendors, parseEmailInput, analyzeEmailInput, AnalysisReportSchema } from "../src";
import { raw, crlf } from "./helpers";
function run(...headers: string[]) {
  const parsed = parseEmailInput(raw(crlf(headers)));
  if (!parsed.ok) throw new Error(parsed.error.code);
  return analyzeVendors(parsed.value).observations;
}
describe("SpamAssassin-compatible vendor headers", () => {
  it("extracts reported score and threshold", () => {
    expect(run("X-Spam-Status: Yes, score=7.2 required=6 tests=RULE_A,RULE_B autolearn=no")[0]?.fields).toEqual({verdict:"spam",score:7.2,required:6,tests:["RULE_A","RULE_B"],autolearn:"no"});
  });
  it("does not assume a threshold", () => expect(run("X-Spam-Status: No, score=-1")[0]?.fields).toEqual({verdict:"nonspam",score:-1}));
  it("rejects duplicate scores", () => expect(run("X-Spam-Status: Yes, score=1 score=9")[0]?.status).toBe("malformed"));
  it("counts stars", () => expect(run("x-spam-level: ***")[0]?.fields).toEqual({stars:3}));
  it("rejects invalid stars", () => expect(run("X-Spam-Level: **x")[0]?.status).toBe("malformed"));
  it("preserves conflicting flags", () => expect(run("X-Spam-Flag: YES","X-Spam-Flag: NO").map(x=>x.fields.verdict)).toEqual(["spam","nonspam"]));
  it("extracts checker version", () => expect(run("X-Spam-Checker-Version: SpamAssassin 4.0.1 (build) on mx.example")[0]?.fields).toEqual({version:"4.0.1",hostname:"mx.example"}));
  it("does not attribute generic scores", () => expect(run("X-Spam-Score: 9")[0]).toMatchObject({vendor:"unknown",source:null,trust:{level:"indeterminate"},fields:{score:9}}));
  it("preserves report text and evidence", () => expect(run("X-Spam-Report: Example report")[0]).toMatchObject({fields:{text:"Example report"},evidence:{headerIndex:0,headerName:"X-Spam-Report"}}));
  it("ignores unrelated headers", () => expect(run("Subject: hello")).toEqual([]));
});

describe("Expanded vendor registry", () => {
  it("parses Cisco filtering without inferring spam", () => expect(run("X-IronPort-Anti-Spam-Filtered: true")[0]).toMatchObject({vendor:"ironport-compatible",fields:{reportedFiltered:"true"},trust:{level:"indeterminate"}}));
  it("preserves Cisco opaque scan data", () => expect(run("X-IronPort-AV: E=Example;i=123")[0]?.status).toBe("opaque"));
  it("parses AMP verdict", () => expect(run("X-Amp-Result: Malicious")[0]?.fields).toEqual({reportedVerdict:"malicious"}));
  it("keeps unknown AMP verdict opaque", () => expect(run("X-Amp-Result: future")[0]?.status).toBe("opaque"));
  it("recognizes Proofpoint", () => expect(run("X-Proofpoint-Spam-Details: score=9")[0]).toMatchObject({vendor:"proofpoint-compatible",status:"opaque"}));
  it("extracts Mimecast numeric syntax only", () => expect(run("X-Mimecast-Spam-Score: 4.5")[0]).toMatchObject({fields:{reportedNumber:4.5},source:null}));
  it("rejects invalid Barracuda number", () => expect(run("X-Barracuda-Spam-Score: NaN")[0]?.status).toBe("malformed"));
  it("preserves Trend Micro opaque codes", () => expect(run("X-TMASE-SNAP-Result: 9")[0]).toMatchObject({vendor:"trendmicro-compatible",status:"opaque"}));
  it("extracts OVH numeric syntax", () => expect(run("X-Ovh-Spam-Score: -2")[0]?.fields).toEqual({reportedNumber:-2}));
  it("recognizes SpamExperts", () => expect(run("X-SpamExperts-Class: unknown")[0]?.vendor).toBe("spamexperts-compatible"));
  it("recognizes Cloudmark and FireEye", () => expect(run("X-Cloudmark-Analysis: abc","X-FireEye: abc").map(x=>x.vendor)).toEqual(["cloudmark-compatible","fireeye-compatible"]));
  it("distinguishes SES scan types and uncertainty", () => expect(run("X-SES-Spam-Verdict: GRAY","X-SES-Virus-Verdict: PROCESSING_FAILED").map(x=>x.fields)).toEqual([{reportedVerdict:"GRAY",scan:"spam",meaning:"reported inconclusive scan"},{reportedVerdict:"PROCESSING_FAILED",scan:"virus",meaning:"reported scan failure"}]));
  it("preserves unknown SES verdict", () => expect(run("X-SES-Spam-Verdict: FUTURE")[0]?.status).toBe("opaque"));
  it("does not attribute unknown security headers", () => expect(run("X-Spam-Future: 9","X-Policy: abc").map(x=>x.vendor)).toEqual(["unknown","unknown"]));
  it("preserves duplicate evidence", () => expect(run("X-SES-Spam-Verdict: PASS","X-SES-Spam-Verdict: FAIL").map(x=>x.evidence.headerIndex)).toEqual([0,1]));
  it("bounds extracted values", () => expect(run("X-TMASE-Version: "+"a".repeat(2049))[0]?.status).toBe("opaque"));
  it("does not reinterpret encoded verdict syntax", () => expect(run("X-SES-Spam-Verdict: =?UTF-8?Q?PASS?=")[0]?.status).toBe("opaque"));
  it("handles empty numeric values", () => expect(run("X-Mimecast-Spam-Score:")[0]?.status).toBe("malformed"));
});

it("retains folded rule lists", () => expect(run("X-Spam-Status: Yes, score=7 tests=A,", " B,C required=5")[0]?.fields.tests).toEqual(["A","B","C"]));
it("rejects incomplete status", () => expect(run("X-Spam-Status: Yes, tests=A")[0]?.status).toBe("malformed"));
it("keeps encoded status opaque", () => expect(run("X-Spam-Status: =?UTF-8?Q?Yes?=")[0]?.status).toBe("opaque"));
it("bounds numeric input", () => expect(run("X-Spam-Score: "+"0".repeat(2049))[0]?.status).toBe("opaque"));
it("recognizes future vendor names without attribution", () => expect(run("X-Proofpoint-Future: abc")[0]).toMatchObject({vendor:"unknown",status:"opaque"}));
it("integrates vendor observations without changing risk", () => {
  const metadata = {reportId:"hg-1234567890123456",generatedAt:"2024-01-01T00:00:00Z"};
  const result = analyzeEmailInput(raw(crlf(["X-Spam-Score: 9"])), metadata);
  if (!result.ok) throw new Error(result.error.code);
  expect(result.value.vendors?.observations[0]?.fields).toEqual({score:9});
  expect(AnalysisReportSchema.safeParse(result.value).success).toBe(true);
  const {vendors, ...legacy} = result.value;
  expect(vendors).toBeDefined();
  expect(AnalysisReportSchema.safeParse(legacy).success).toBe(false);
});

it("reports header count exhaustion", () => {
  const parsed = parseEmailInput(raw(crlf(Array.from({length:1001}, () => "X-Spam-Flag: YES"))));
  if (!parsed.ok) throw new Error(parsed.error.code);
  const result = analyzeVendors(parsed.value);
  expect(result.observations).toHaveLength(1000);
  expect(result.limitations).toHaveLength(2);
});
it("keeps truncated vendor evidence opaque", () => {
  const parsed = parseEmailInput(raw(crlf(["X-Spam-Report: " + "a".repeat(65537)])));
  if (!parsed.ok) throw new Error(parsed.error.code);
  const result = analyzeVendors(parsed.value);
  expect(result.observations[0]?.status).toBe("opaque");
  expect(result.limitations).toHaveLength(2);
});
it("recognizes additional documented Cisco names without guessing values", () => {
  expect(run("X-Amp-Original-Verdict: FILE UNKNOWN", "X-IronPort-Outbreak-Status: future").map(o => o.status)).toEqual(["opaque", "opaque"]);
});
it("rejects forged and repeated vendor evidence in reports", () => {
  const result = analyzeEmailInput(raw(crlf(["X-Spam-Score: 9"])), {reportId:"hg-1234567890123456",generatedAt:"2024-01-01T00:00:00Z"});
  if (!result.ok) throw new Error(result.error.code);
  const observation = result.value.vendors?.observations[0];
  if (!observation) throw new Error("Missing vendor observation");
  for (const observations of [[{...observation, evidence:{...observation.evidence, rawValue:"forged"}}], [observation, observation]]) {
    expect(AnalysisReportSchema.safeParse({...result.value, vendors:{observations, limitations:[]}}).success).toBe(false);
  }
});
it("has no explicit vendor registry name collisions", () => {
  const names = vendorHeaderNames();
  expect(new Set(names).size).toBe(names.length);
});
