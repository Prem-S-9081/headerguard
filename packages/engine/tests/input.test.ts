import { describe, expect, it } from "vitest";
import { LIMITS, validateInput } from "../src";
import { SAMPLE_HEADERS, bytes, eml, raw } from "./helpers";

const code = (r: ReturnType<typeof validateInput>) => (r.ok ? "OK" : r.error.code);

describe("validateInput: accepted input", () => {
  it("accepts pasted headers", () => {
    const r = validateInput(raw(SAMPLE_HEADERS));
    expect(r.ok).toBe(true);
    if (r.ok) { expect(r.value.kind).toBe("raw-headers"); expect(r.value.bodyIgnored).toBe(false); }
  });
  it("accepts an .eml and returns only the header block", () => {
    const r = validateInput(eml(SAMPLE_HEADERS + "\r\n<html><script>alert(1)</script></html>\r\n"));
    expect(r.ok).toBe(true);
    if (r.ok) { expect(r.value.bodyIgnored).toBe(true); expect(r.value.headerText).not.toContain("<script>"); }
  });
  it("judges content, not file name: valid headers in a file named .txt or with no name", () => {
    expect(code(validateInput(eml(SAMPLE_HEADERS, "notes.txt")))).toBe("OK");
    expect(code(validateInput(eml(SAMPLE_HEADERS, null)))).toBe("OK");
  });
  it("tolerates a leading BOM, leading blank lines and an mbox From line", () => {
    expect(code(validateInput(raw("\uFEFF\r\n\r\nFrom: a@b.example\r\n")))).toBe("OK");
    expect(code(validateInput(eml("From - Mon Jan  1 10:00:00 2024\r\nFrom: a@b.example\r\n")))).toBe("OK");
  });
  it("ignores null bytes that appear only in the body (body is never decoded)", () => {
    const head = bytes("From: a@b.example\r\n\r\n");
    const body = new Uint8Array([0, 1, 2, 0, 255]);
    const all = new Uint8Array(head.length + body.length); all.set(head); all.set(body, head.length);
    expect(code(validateInput(eml(all)))).toBe("OK");
  });
  it("keeps invalid UTF-8 header bytes visible via Latin-1 fallback and flags it", () => {
    const b = new Uint8Array([...bytes("Subject: caf"), 0xe9, ...bytes("\r\nFrom: a@b.example\r\n")]);
    const r = validateInput(eml(b));
    expect(r.ok).toBe(true);
    if (r.ok) { expect(r.value.encoding).toBe("latin1-fallback"); expect(r.value.headerText).toContain("café"); expect(r.value.issues[0]?.code).toBe("invalid-encoding"); }
  });
});

describe("validateInput: rejected input", () => {
  it("rejects empty and whitespace-only input", () => {
    expect(code(validateInput(raw("")))).toBe("EMPTY_INPUT");
    expect(code(validateInput(raw("  \r\n \t\r\n")))).toBe("EMPTY_INPUT");
    expect(code(validateInput(eml(new Uint8Array(0))))).toBe("EMPTY_INPUT");
  });
  it("rejects oversized text and files", () => {
    expect(code(validateInput(raw("a".repeat(LIMITS.MAX_HEADER_TEXT_CHARS + 1))))).toBe("INPUT_TOO_LARGE");
    expect(code(validateInput(eml(new Uint8Array(LIMITS.MAX_EML_BYTES + 1))))).toBe("INPUT_TOO_LARGE");
  });
  it("rejects an .eml whose header block alone is too large (no blank line)", () => {
    const line = "X-Pad: " + "a".repeat(990) + "\r\n";
    const big = line.repeat(Math.ceil((LIMITS.MAX_HEADER_BLOCK_BYTES + 10) / line.length));
    expect(code(validateInput(eml(big)))).toBe("HEADER_BLOCK_TOO_LARGE");
  });
  it("rejects a large header block of valid lines in pasted text", () => {
    const line = "X-Pad: " + "a".repeat(100) + "\n";
    expect(code(validateInput(raw(line.repeat(2000))))).toBe("OK"); // ~210K chars is under the limit
    expect(code(validateInput(raw(line.repeat(2600))))).toBe("INPUT_TOO_LARGE");
  });
  it.each([
    ["Windows executable", [0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]],
    ["ELF", [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]],
    ["PDF", [...Array.from("%PDF-1.7\n")].map((c) => c.charCodeAt(0))],
    ["ZIP/Office", [0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]],
    ["Outlook .msg (OLE)", [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]],
    ["PNG", [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]],
  ])("rejects %s content even when named message.eml", (_label, sig) => {
    expect(code(validateInput(eml(new Uint8Array(sig), "message.eml")))).toBe("BINARY_CONTENT");
  });
  it("does not reject a text file that merely starts with 'MZ'", () => {
    expect(code(validateInput(eml("MZ-Version: 1\r\nFrom: a@b.example\r\n")))).toBe("OK");
  });
  it("rejects null bytes in the header block", () => {
    expect(code(validateInput(raw("From: a@b.example\u0000\r\nTo: c@d.example\r\n")))).toBe("NULL_BYTE");
    expect(code(validateInput(eml(new Uint8Array([...bytes("From: a@b"), 0, ...bytes(".example\r\n")]))))).toBe("NULL_BYTE");
  });
  it("rejects UTF-16 files with a clear code", () => {
    expect(code(validateInput(eml(new Uint8Array([0xff, 0xfe, 0x46, 0x00, 0x72, 0x00]))))).toBe("UNSUPPORTED_ENCODING");
  });
  it("rejects control-character noise", () => {
    expect(code(validateInput(raw("From: a@b.example\r\n" + "\u0001\u0002\u0003\u0004".repeat(50))))).toBe("BINARY_CONTENT");
  });
  it("rejects text that is not RFC 822-like", () => {
    expect(code(validateInput(raw("Hello, please find my invoice attached.")))).toBe("NOT_RFC822");
    expect(code(validateInput(raw("<html><body>Show original</body></html>")))).toBe("NOT_RFC822");
    expect(code(validateInput(raw("From - Mon Jan 1\r\nnot a header either\r\n")))).toBe("NOT_RFC822");
  });
  it("rejects wrong shapes and unsafe file names without throwing", () => {
    for (const bad of [null, undefined, 42, "From: a@b", [], {}, { kind: "raw-headers" }, { kind: "eml", bytes: "x", fileName: null }, { kind: "nope" }])
      expect(code(validateInput(bad))).toBe("INVALID_INPUT_SHAPE");
    expect(code(validateInput(eml(SAMPLE_HEADERS, "../../etc/passwd")))).toBe("INVALID_FILE_NAME");
    expect(code(validateInput(eml(SAMPLE_HEADERS, "a\u0000.eml")))).toBe("INVALID_FILE_NAME");
  });
  it("returns controlled errors: static message, no stack, never echoes the input", () => {
    const secret = "SECRET-TOKEN-12345";
    const r = validateInput(raw(secret + " is not a header"));
    expect(r.ok).toBe(false);
    if (!r.ok) {
      const dump = JSON.stringify(r.error);
      expect(dump).not.toContain(secret);
      expect(dump).not.toMatch(/\bat\s.+\(.+:\d+:\d+\)/);
      expect(Object.keys(r.error).sort()).toEqual(["code", "message"]);
    }
  });
});
