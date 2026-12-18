import { EmailInputSchema, type ParseIssue } from "../schemas";
import { LIMITS } from "../limits";
import { isHeaderFieldLine, isMboxFromLine } from "../parser/header-line";
import { decodeHeaderBytes, utf8ByteLength } from "./decode";
import { detectBinarySignature, hasNullByte, hasUtf16Bom, looksBinaryBytes, looksBinaryText } from "./sniff";
import { fail, type InputErrorCode, type NormalizedInput, type Result } from "./types";

/** Offset of the first blank line (end of header block) or -1. Linear, bounded by `limit`. */
function findBlankLineBytes(b: Uint8Array, start: number, limit: number): number {
  let lineStart = start;
  for (let i = start; i < limit; i++) {
    if (b[i] === 0x0a) {
      const crlf = i > lineStart && b[i - 1] === 0x0d ? 1 : 0;
      if (i - lineStart - crlf === 0) return lineStart;
      lineStart = i + 1;
    }
  }
  return -1;
}

function findBlankLineText(t: string, start: number): number {
  let lineStart = start;
  for (;;) {
    const nl = t.indexOf("\n", lineStart);
    if (nl === -1) return -1;
    const crlf = nl > lineStart && t.charCodeAt(nl - 1) === 13 ? 1 : 0;
    if (nl - lineStart - crlf === 0) return lineStart;
    lineStart = nl + 1;
  }
}

function skipLeadingBlankBytes(b: Uint8Array): number {
  let i = 0;
  while (i < b.length && (b[i] === 0x0a || b[i] === 0x0d)) i++;
  return i;
}

function mapSchemaFailure(raw: unknown, issues: ReadonlyArray<{ code: string; message: string; path: ReadonlyArray<PropertyKey> }>): InputErrorCode {
  const first = issues[0];
  if (!first) return "INVALID_INPUT_SHAPE";
  const field = first.path[first.path.length - 1];
  if (field === "fileName") return "INVALID_FILE_NAME";
  if (field === "text" && first.code === "too_small") return "EMPTY_INPUT";
  if (field === "text" && first.code === "too_big") return "INPUT_TOO_LARGE";
  if (field === "bytes" && first.message === "empty file") return "EMPTY_INPUT";
  if (field === "bytes" && first.message === "file too large") return "INPUT_TOO_LARGE";
  void raw;
  return "INVALID_INPUT_SHAPE";
}

/**
 * Module 1 – Input Handler. Validates shape (Zod), size and content; returns only the header block.
 * Never throws; errors are typed and carry static messages.
 */
export function validateInput(raw: unknown): Result<NormalizedInput> {
  try {
    const parsed = EmailInputSchema.safeParse(raw);
    if (!parsed.success) return fail(mapSchemaFailure(raw, parsed.error.issues));
    const input = parsed.data;
    const issues: ParseIssue[] = [];
    let text: string;
    let encoding: "utf-8" | "latin1-fallback" = "utf-8";
    let bodyIgnored = false;
    let sizeBytes: number;

    if (input.kind === "eml") {
      const bytes = input.bytes;
      sizeBytes = bytes.byteLength;
      if (hasUtf16Bom(bytes)) return fail("UNSUPPORTED_ENCODING");
      if (detectBinarySignature(bytes)) return fail("BINARY_CONTENT");
      const start = skipLeadingBlankBytes(bytes);
      const limit = Math.min(bytes.length, start + LIMITS.MAX_HEADER_BLOCK_BYTES + 1);
      const blank = findBlankLineBytes(bytes, start, limit);
      let end: number;
      if (blank !== -1) { end = blank; bodyIgnored = true; }
      else if (bytes.length - start > LIMITS.MAX_HEADER_BLOCK_BYTES) return fail("HEADER_BLOCK_TOO_LARGE");
      else end = bytes.length;
      if (end - start > LIMITS.MAX_HEADER_BLOCK_BYTES) return fail("HEADER_BLOCK_TOO_LARGE");
      const block = bytes.subarray(start, end);
      if (hasNullByte(block)) return fail("NULL_BYTE");
      if (looksBinaryBytes(block)) return fail("BINARY_CONTENT");
      const decoded = decodeHeaderBytes(block);
      if (!decoded.ok) return fail("ENVIRONMENT_UNSUPPORTED");
      text = decoded.text;
      encoding = decoded.encoding;
      if (encoding === "latin1-fallback") {
        issues.push({ code: "invalid-encoding", message: "Header bytes are not valid UTF-8; decoded byte-for-byte as Latin-1.", headerIndex: null });
      }
    } else {
      sizeBytes = utf8ByteLength(input.text);
      let t = input.text.charCodeAt(0) === 0xfeff ? input.text.slice(1) : input.text;
      let s = 0;
      while (s < t.length && (t.charCodeAt(s) === 10 || t.charCodeAt(s) === 13)) s++;
      t = t.slice(s);
      const blank = findBlankLineText(t, 0);
      if (blank !== -1) { bodyIgnored = true; t = t.slice(0, blank); }
      if (t.indexOf("\u0000") !== -1) return fail("NULL_BYTE");
      if (looksBinaryText(t)) return fail("BINARY_CONTENT");
      text = t;
    }

    if (text.trim().length === 0) return fail("EMPTY_INPUT");
    if (text.length > LIMITS.MAX_HEADER_TEXT_CHARS) return fail("HEADER_BLOCK_TOO_LARGE");

    // RFC 822-ness: first line must be a header field (or a single mbox "From " line before one).
    const firstNl = text.indexOf("\n");
    const firstLine = (firstNl === -1 ? text : text.slice(0, firstNl)).replace(/\r$/, "");
    if (!isHeaderFieldLine(firstLine)) {
      if (!isMboxFromLine(firstLine)) return fail("NOT_RFC822");
      const rest = firstNl === -1 ? "" : text.slice(firstNl + 1);
      const nl2 = rest.indexOf("\n");
      const second = (nl2 === -1 ? rest : rest.slice(0, nl2)).replace(/\r$/, "");
      if (!isHeaderFieldLine(second)) return fail("NOT_RFC822");
    }

    return { ok: true, value: { kind: input.kind, headerText: text, sizeBytes, encoding, bodyIgnored, issues } };
  } catch {
    return fail("INTERNAL_ERROR");
  }
}
