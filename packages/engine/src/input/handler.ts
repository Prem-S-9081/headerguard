import { EmailInputSchema, type ParseIssue } from "../schemas";
import { LIMITS } from "../limits";
import { isHeaderFieldLine, isMboxFromLine } from "../parser/header-line";
import { decodeHeaderBytes, utf8ByteLength } from "./decode";
import { detectBinarySignature, hasNullByte, hasUtf16Bom, looksBinaryBytes, looksBinaryText } from "./sniff";
import { fail, type InputErrorCode, type NormalizedInput, type Result } from "./types";

/** Stop at the first possible body boundary; never inspect body text to resolve ambiguity. */
function scanBoundary(length: number, at: (i: number) => number, start: number, limit: number): { blank: number; uncertain: boolean } {
  let lineStart = start;
  let uncertain = false;
  let previousEol = 0;
  let whitespaceOnly = true;
  for (let i = start; i < limit; i++) {
    const c = at(i);
    if (c !== 10 && c !== 13) {
      if (c !== 32 && c !== 9) whitespaceOnly = false;
      continue;
    }
    const paired = c === 13 && i + 1 < length && at(i + 1) === 10;
    const eol = paired ? 2 : c === 13 ? 3 : 1;
    if (eol === 3 || (previousEol !== 0 && previousEol !== eol)) uncertain = true;
    if (i === lineStart) return { blank: lineStart, uncertain };
    if (whitespaceOnly) return { blank: lineStart, uncertain: true };
    if (paired && i + 1 < limit) i++;
    previousEol = eol;
    lineStart = i + 1;
    whitespaceOnly = true;
  }
  return { blank: -1, uncertain };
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
      const start = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
      if (bytes[start] === 10 || bytes[start] === 13) return fail("EMPTY_INPUT");
      const limit = Math.min(bytes.length, start + LIMITS.MAX_HEADER_BLOCK_BYTES + 1);
      const { blank, uncertain } = scanBoundary(bytes.length, i => bytes[i]!, start, limit);
      if (uncertain) issues.push({ code: "ambiguous-header-boundary", message: "Noncanonical or mixed line endings or whitespace-only separators may conceal additional headers; analysis stops at the first possible body boundary.", headerIndex: null });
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
        issues.push({ code: "invalid-encoding", message: "Header encoding is uncertain: valid UTF-8 was preserved and malformed bytes were mapped individually as Latin-1.", headerIndex: null });
      }
    } else {
      sizeBytes = utf8ByteLength(input.text);
      let t = input.text.charCodeAt(0) === 0xfeff ? input.text.slice(1) : input.text;
      let s = 0;
      while (s < t.length && (t.charCodeAt(s) === 10 || t.charCodeAt(s) === 13)) s++;
      t = t.slice(s);
      const { blank, uncertain } = scanBoundary(t.length, i => t.charCodeAt(i), 0, t.length);
      if (uncertain) issues.push({ code: "ambiguous-header-boundary", message: "Noncanonical or mixed line endings or whitespace-only separators may conceal additional headers; analysis stops at the first possible body boundary.", headerIndex: null });
      if (blank !== -1) { bodyIgnored = true; t = t.slice(0, blank); }
      if (t.indexOf("\u0000") !== -1) return fail("NULL_BYTE");
      if (looksBinaryText(t)) return fail("BINARY_CONTENT");
      text = t;
    }

    if (text.trim().length === 0) return fail("EMPTY_INPUT");
    if (text.length > LIMITS.MAX_HEADER_TEXT_CHARS) return fail("HEADER_BLOCK_TOO_LARGE");

    // RFC 822-ness: first line must be a header field (or a single mbox "From " line before one).
    const lines = text.split(/\r\n|[\r\n]/, 2);
    const firstLine = lines[0] ?? "";
    if (!isHeaderFieldLine(firstLine)) {
      if (!isMboxFromLine(firstLine)) return fail("NOT_RFC822");
      const second = lines[1] ?? "";
      if (!isHeaderFieldLine(second)) return fail("NOT_RFC822");
    }

    return { ok: true, value: { kind: input.kind, headerText: text, sizeBytes, encoding, bodyIgnored, issues } };
  } catch {
    return fail("INTERNAL_ERROR");
  }
}
