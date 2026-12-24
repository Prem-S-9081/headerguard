/**
 * TextDecoder is a web-platform standard (browsers, Node, extension workers) but is not in the
 * ES2022 lib. Accessing it via globalThis keeps the engine free of DOM/Node type dependencies.
 */
interface Utf8Decoder { decode(input: Uint8Array): string }
type DecoderCtor = new (label: string, options: { fatal: boolean }) => Utf8Decoder;

export type DecodeResult = { ok: true; text: string; encoding: "utf-8" | "latin1-fallback" } | { ok: false };

export function decodeHeaderBytes(bytes: Uint8Array): DecodeResult {
  const Ctor = (globalThis as unknown as { TextDecoder?: DecoderCtor }).TextDecoder;
  if (!Ctor) return { ok: false };
  try {
    const text = new Ctor("utf-8", { fatal: true }).decode(bytes);
    return { ok: true, text: text.charCodeAt(0) === 0xfeff ? text.slice(1) : text, encoding: "utf-8" };
  } catch {
    // Preserve valid scalar sequences; consume only one byte on a malformed sequence.
    // This cannot swallow a subsequent valid lead byte. Output is bounded by input length.
    const chunks: string[] = [];
    let chunk = "";
    for (let i = 0; i < bytes.length;) {
      const lead = bytes[i]!;
      const width = lead >= 0xc2 && lead <= 0xdf ? 2
        : lead >= 0xe0 && lead <= 0xef ? 3
        : lead >= 0xf0 && lead <= 0xf4 ? 4 : 1;
      let scalar = lead;
      let valid = width > 1 && i + width <= bytes.length;
      if (valid) {
        scalar = lead & (0x7f >> width);
        for (let j = 1; j < width; j++) {
          const next = bytes[i + j]!;
          if (next < 0x80 || next > 0xbf) { valid = false; break; }
          scalar = (scalar << 6) | (next & 0x3f);
        }
        const minimum = width === 2 ? 0x80 : width === 3 ? 0x800 : 0x10000;
        if (scalar < minimum || scalar > 0x10ffff || (scalar >= 0xd800 && scalar <= 0xdfff)) valid = false;
      }
      // Match the existing leading BOM handling on the strict UTF-8 path.
      if (!(i === 0 && valid && scalar === 0xfeff)) {
        chunk += valid ? String.fromCodePoint(scalar) : String.fromCharCode(lead);
      }
      i += valid ? width : 1;
      if (chunk.length >= 8192) { chunks.push(chunk); chunk = ""; }
    }
    chunks.push(chunk);
    const out = chunks.join("");
    return { ok: true, text: out, encoding: "latin1-fallback" };
  }
}

export function utf8ByteLength(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) { n += 4; i++; }
    else n += 3;
  }
  return n;
}
