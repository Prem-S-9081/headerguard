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
    // Invalid UTF-8: decode byte-for-byte so the original octets stay visible as evidence.
    let out = "";
    for (let i = 0; i < bytes.length; i += 8192) {
      out += String.fromCharCode(...bytes.subarray(i, Math.min(i + 8192, bytes.length)));
    }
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
