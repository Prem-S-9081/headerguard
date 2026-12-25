import { expect, it } from "vitest";
import { analyzeEmailInput, AnalysisReportSchema, validateInput } from "../src";
import { decodeHeaderBytes } from "../src/input/decode";
import { assessRisk } from "../src/risk";
import { bytes, eml } from "./helpers";

it("preserves ASCII and valid UTF-8 including supplementary scalars", () => {
  for (const text of ["ASCII", "café 漢 😀 \u202e", "\u0080\u07ff\u0800\ud7ff\ue000\u{10ffff}"]) {
    expect(decodeHeaderBytes(bytes(text))).toEqual({ok: true, text, encoding: "utf-8"});
  }
});
it("preserves valid Unicode on both sides of malformed bytes", () => {
  expect(decodeHeaderBytes(new Uint8Array([...bytes("\u202e"), 255, ...bytes("😀")]))).toEqual({ok: true, text: "\u202eÿ😀", encoding: "latin1-fallback"});
});
it("rejects overlong, surrogate and out-of-range scalar encodings", () => {
  for (const invalid of [[0xc0,0xaf], [0xe0,0x80,0xaf], [0xed,0xa0,0x80], [0xf4,0x90,0x80,0x80], [0xf5,0x80,0x80,0x80]]) {
    expect(decodeHeaderBytes(new Uint8Array([...invalid, ...bytes("\u202e")]))).toEqual({ok: true, text: String.fromCharCode(...invalid) + "\u202e", encoding: "latin1-fallback"});
  }
});
it("does not consume a valid lead after an incomplete sequence", () => {
  expect(decodeHeaderBytes(new Uint8Array([0xf0,0x9f,...bytes("\u202e"),0xe2]))).toEqual({ok: true, text: "ð\u009f\u202eâ", encoding: "latin1-fallback"});
});
it("handles a leading BOM on the fallback path", () => {
  expect(decodeHeaderBytes(new Uint8Array([...bytes("\ufeffFrom: a@example.com"),255]))).toEqual({ok: true, text: "From: a@example.comÿ", encoding: "latin1-fallback"});
});
it("retains bidi findings and discloses encoding uncertainty without changing risk classification", () => {
  const r = analyzeEmailInput(eml(new Uint8Array([...bytes('From: "\u202egnp.exe" <a@bank.com>\r\nX-z: '),255,13,10])));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.findings.map(f => f.ruleId)).toContain("DET-014");
  expect(r.value.completeness).toEqual({headerAnalysis: "incomplete", reportOutput: "complete", reasons: ["encoding-uncertainty"]});
  expect(r.value.parsed.issues.map(i => i.code)).toContain("invalid-encoding");
  expect(r.value.risk.summary).toMatch(/^Incomplete header analysis/);
  expect(r.value.risk.classification).toBe(assessRisk(r.value.findings).classification);
  expect(r.value.limitations.join(" ")).toContain("encoding uncertainty");
  expect(AnalysisReportSchema.safeParse({...r.value, parsed: {...r.value.parsed, limitReasons: []}}).success).toBe(false);
});
it("ignores malformed bytes after the header boundary", () => {
  const r = analyzeEmailInput(eml(new Uint8Array([...bytes("From: a@example.com\r\n\r\n"),255,0,0xe2])));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.completeness.headerAnalysis).toBe("complete");
  expect(r.value.parsed.issues.map(i => i.code)).not.toContain("invalid-encoding");
});
it("retains unsupported UTF-16 rejection", () => {
  const r = validateInput(eml(new Uint8Array([255,254,65,0])));
  expect(r.ok ? "OK" : r.error.code).toBe("UNSUPPORTED_ENCODING");
});
