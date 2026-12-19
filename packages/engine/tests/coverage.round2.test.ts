import { afterEach, expect, it, vi } from "vitest";
import { analyzeEmailInput, parseEmailInput, LIMITS } from "../src";
import { decodeHeaderBytes, utf8ByteLength } from "../src/input/decode";
import { detectBinarySignature, hasUtf16Bom, hasNullByte, looksBinaryBytes, looksBinaryText } from "../src/input/sniff";
import { domain, scan } from "../src/shared/header-syntax";
import { IssueSink, excerpt } from "../src/parser/issues";
import { parseRfc5322Date } from "../src/parser/date";
import { parseHeaderLine } from "../src/parser/header-line";
import { tokenizeHeaderBlock } from "../src/parser/tokenize";
import { raw, eml, crlf } from "./helpers";

afterEach(() => { vi.unstubAllGlobals(); });

it("fails safely without a platform decoder", () => {
  const input = eml("Subject: test\r\n");
  vi.stubGlobal("TextDecoder", undefined);
  expect(decodeHeaderBytes(input.bytes)).toEqual({ ok: false });
  expect(parseEmailInput(input)).toMatchObject({ ok: false, error: { code: "ENVIRONMENT_UNSUPPORTED" } });
});
it("preserves invalid UTF-8 across decoding chunks", () => {
  const b = new Uint8Array(8193).fill(0xe9);
  expect(decodeHeaderBytes(b)).toEqual({ ok: true, text: "é".repeat(b.length), encoding: "latin1-fallback" });
});
it.each(["", "ASCII", "é", "€", "😀", "\ud800"])("counts UTF-8 bytes for %j", s => {
  expect(utf8ByteLength(s)).toBe(new TextEncoder().encode(s).length);
});
it("distinguishes binary signatures from ordinary text", () => {
  expect(detectBinarySignature(Uint8Array.of(0x4d, 0x5a, 0))).toBe("Windows executable");
  expect(detectBinarySignature(Uint8Array.of(0x4d, 0x5a, 65))).toBeNull();
  expect(detectBinarySignature(Uint8Array.of(0x4d))).toBeNull();
  expect(detectBinarySignature(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46))).toBe("ELF executable");
  expect(hasUtf16Bom(Uint8Array.of(0xfe, 0xff))).toBe(true);
  expect(hasUtf16Bom(Uint8Array.of(0xff, 0xfe))).toBe(true);
  expect(hasUtf16Bom(Uint8Array.of(0xff))).toBe(false);
  expect(hasNullByte(Uint8Array.of(65, 0))).toBe(true);
  expect(hasNullByte(Uint8Array.of(65))).toBe(false);
});
it("checks binary ratios including empty and exact boundary", () => {
  for (const s of ["", "abc", "\t\r\n", "\u0001" + "a".repeat(49)]) {
    expect(looksBinaryText(s)).toBe(false);
    expect(looksBinaryBytes(new TextEncoder().encode(s))).toBe(false);
  }
  expect(looksBinaryText("\u007fA")).toBe(true);
  expect(looksBinaryBytes(Uint8Array.of(127, 65))).toBe(true);
});
it("rejects mbox envelope without a following field", () => {
  expect(parseEmailInput(raw("From sender\r\ninvalid"))).toMatchObject({ ok: false, error: { code: "NOT_RFC822" } });
});
it("bounds diagnostic collection and excerpts", () => {
  const sink = new IssueSink();
  sink.addIssue({ code: "malformed-header-line", message: "x".repeat(600), headerIndex: 0 });
  expect(sink.items[0]?.message).toHaveLength(500);
  for (let i = 0; i < LIMITS.MAX_ISSUES + 5; i++) sink.add("malformed-header-line", "bad");
  expect(sink.items).toHaveLength(LIMITS.MAX_ISSUES);
  expect(sink.items.at(-1)?.code).toBe("truncated-input");
  expect(excerpt("abcdef", 3)).toBe("abc…");
});
it("handles malformed field names and bounded continuations", () => {
  expect(parseHeaderLine("   : x")).toBeNull();
  const sink = new IssueSink();
  const t = tokenizeHeaderBlock(" orphan\r\nSubject: " + "x".repeat(LIMITS.MAX_HEADER_VALUE_CHARS) + "\r\n more\r\n ignored\r\n\r\nbody", sink);
  expect(t.headers).toHaveLength(1);
  expect(t.headers[0]?.rawValue).toHaveLength(LIMITS.MAX_HEADER_VALUE_CHARS);
  expect(sink.items.some(i => i.code === "header-too-long")).toBe(true);
});
it("handles folded value crossing the cap", () => {
  const sink = new IssueSink();
  const t = tokenizeHeaderBlock("Subject:" + "x".repeat(LIMITS.MAX_HEADER_VALUE_CHARS - 1) + "\r\n more\r\n ignored", sink);
  expect(t.headers[0]?.rawValue).toHaveLength(LIMITS.MAX_HEADER_VALUE_CHARS);
  expect(sink.items.filter(i => i.code === "header-too-long")).toHaveLength(1);
});
it.each(["1 Jan 2024 24:00 +0000", "1 Jan 2024 12:60 +0000", "1 Jan 2024 12:00:60 +0000", "1 Jan 2024 12:00 +2460", "1 Jan 2024 12:00 +0060", "1 Jan 2024 12:00 XYZ"])("rejects invalid date %s", s => {
  expect(parseRfc5322Date(s)).toBeNull();
});
it("protects bracketed delimiters and escaped comment characters", () => {
  expect(scan('mx; spf=pass reason="a;b" (x\\)y); x=[a;b]')).toEqual({ parts: ["mx", 'spf=pass reason="a;b"', "x=[a;b]"], malformed: false });
  expect(scan("mx; x=[a").malformed).toBe(true);
  expect(scan("mx; x=(a\\").malformed).toBe(true);
});
it.each([null, "", "-bad.example", "bad-.example", "a..example", "a".repeat(254)])("rejects invalid domain %s", s => expect(domain(s)).toBeNull());
it("normalizes a reported mailbox domain", () => expect(domain("<a@EXAMPLE.COM>")).toBe("example.com"));

function run(...lines: string[]) {
  const r = analyzeEmailInput(raw(crlf(lines)));
  if (!r.ok) throw new Error(r.error.code);
  return r.value;
}
it("preserves spaced properties and unknown result tokens", () => {
  const f = run("From: a@example.com", 'Authentication-Results: "mx" 1; spf/1 = pass smtp.mailfrom = example.com reason = "a b"; dkim=not-reported').authentication;
  expect(f[0]?.identities.mailFromDomain).toBe("example.com");
  expect(f[0]?.properties.reason).toBe("a b");
  expect(f[1]?.reportedResult).toBe("unrecognized");
});
it("does not align ambiguous From fields", () => {
  const f = run("From: a@example.com", "From: b@example.com", "Authentication-Results: mx; spf=pass smtp.mailfrom=example.com").authentication[0];
  expect(f?.alignment?.spf).toBe("not-evaluable");
});
it("keeps unknown mechanism within full property budget", () => {
  const f = run("Authentication-Results: mx; custom=magic " + Array.from({ length: LIMITS.MAX_AUTH_PROPERTIES }, (_, i) => `x.p${i}=v`).join(" ")).authentication[0];
  expect(f?.properties["reported-mechanism"]).toBe("custom");
  expect(Object.keys(f?.properties ?? {})).toHaveLength(LIMITS.MAX_AUTH_PROPERTIES);
});
it("does not treat invalid ARC cv as a recognized verdict", () => {
  expect(run("ARC-Seal: i=1; cv=softfail").authentication[0]?.reportedResult).toBe("unrecognized");
});
it("records missing reporter and malformed result limitations", () => {
  const r = run("Authentication-Results: bad reporter; invalid; ; spf=pass", "ARC-Authentication-Results: i=0; mx; dkim=pass");
  expect(r.authentication).toHaveLength(2);
  expect(r.authentication[0]?.reportedBy?.authservId).toBeNull();
  expect(r.authentication[1]?.arcInstance).toBeNull();
  expect(r.limitations.join(" ")).toMatch(/malformed authentication result/);
});
