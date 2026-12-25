import { LIMITS } from "../limits";
import { excerpt, type IssueSink } from "./issues";
import { isMboxFromLine, parseHeaderLine } from "./header-line";

export interface HeaderToken {
  /** Position among header fields, 0 = first field in the message. */
  readonly index: number;
  readonly name: string;
  /** Text after the colon exactly as received, including fold line breaks and original EOLs. */
  readonly rawValue: string;
}

export interface TokenizeResult {
  readonly headers: HeaderToken[];
  readonly truncated: boolean;
}

interface Pending { name: string; raw: string; capped: boolean }

/**
 * Strict RFC 5322 header tokenizer. Differences from a lenient parser are deliberate:
 * nothing is silently dropped. Every line that is not a field or a continuation is reported
 * as a ParseIssue, and raw values keep their original folding and line endings.
 */
export function tokenizeHeaderBlock(text: string, sink: IssueSink): TokenizeResult {
  const headers: HeaderToken[] = [];
  const st: { cur: Pending | null } = { cur: null };
  const n = text.length;
  let pos = 0;
  let lastEol = "";
  let sawFirstLine = false;
  let truncated = false;
  let bareCr = 0;

  const flush = (): void => {
    const c = st.cur;
    if (!c) return;
    headers.push({ index: headers.length, name: c.name, rawValue: c.raw });
    st.cur = null;
  };

  while (pos < n) {
    let end = pos;
    while (end < n && text.charCodeAt(end) !== 10 && text.charCodeAt(end) !== 13) end++;
    let next = end;
    if (end < n) {
      next++;
      if (text.charCodeAt(end) === 13 && text.charCodeAt(next) === 10) next++;
    }
    const eol = text.slice(end, next);
    const line = text.slice(pos, end);
    pos = next;

    if (eol === "\r") bareCr++;
    if (line.length === 0) { flush(); break; } // blank line: end of header block

    const c0 = line.charCodeAt(0);
    if (c0 === 0x20 || c0 === 0x09) {
      const cur = st.cur;
      if (!cur) {
        sink.add("malformed-header-line", `Continuation line with no preceding header ignored: ${excerpt(line)}`);
      } else {
        if (/^[ \t]*$/.test(line)) sink.add("malformed-header-line", "Whitespace-only continuation line treated as part of the previous header.", headers.length);
        if (!cur.capped) {
          cur.raw += lastEol + line;
          if (cur.raw.length > LIMITS.MAX_HEADER_VALUE_CHARS) {
            cur.raw = cur.raw.slice(0, LIMITS.MAX_HEADER_VALUE_CHARS);
            cur.capped = true;
            sink.add("header-too-long", `Header "${excerpt(cur.name, 40)}" exceeds the maximum value length and was truncated.`, headers.length);
          }
        }
      }
    } else {
      const h = parseHeaderLine(line);
      if (!h || h.name.length > LIMITS.MAX_HEADER_NAME_CHARS) {
        flush();
        if (!sawFirstLine && isMboxFromLine(line)) sink.add("malformed-header-line", "Leading mbox 'From ' envelope line ignored.");
        else sink.add("malformed-header-line", `Line is not a valid header field and was not parsed: ${excerpt(line)}`);
      } else {
        flush();
        if (headers.length >= LIMITS.MAX_HEADER_COUNT) {
          truncated = true;
          sink.add("too-many-headers", `More than ${LIMITS.MAX_HEADER_COUNT} header fields; remaining headers were not parsed.`);
          sink.add("truncated-input", "Analysis covers only the first headers in the message.");
          break;
        }
        if (h.hadWhitespaceBeforeColon) sink.add("malformed-header-line", `Obsolete whitespace before colon in header "${excerpt(h.name, 40)}".`, headers.length);
        let raw = line.slice(h.valueStart);
        let capped = false;
        if (raw.length > LIMITS.MAX_HEADER_VALUE_CHARS) {
          raw = raw.slice(0, LIMITS.MAX_HEADER_VALUE_CHARS);
          capped = true;
          sink.add("header-too-long", `Header "${excerpt(h.name, 40)}" exceeds the maximum value length and was truncated.`, headers.length);
        }
        st.cur = { name: h.name, raw, capped };
      }
    }
    sawFirstLine = true;
    lastEol = eol;
  }
  if (st.cur) flush();
  if (bareCr > 0) sink.add("malformed-header-line", `${bareCr} line(s) contain a bare CR character, which parsers may interpret differently.`);
  return { headers, truncated };
}
