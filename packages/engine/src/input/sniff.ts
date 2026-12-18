/** Content sniffing: never trust a file extension. */

const SIGNATURES: ReadonlyArray<{ label: string; bytes: readonly number[]; needsBinaryEvidence?: true }> = [
  { label: "Windows executable", bytes: [0x4d, 0x5a], needsBinaryEvidence: true },
  { label: "ELF executable", bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { label: "Mach-O executable", bytes: [0xfe, 0xed, 0xfa, 0xce] },
  { label: "Mach-O executable", bytes: [0xfe, 0xed, 0xfa, 0xcf] },
  { label: "Mach-O executable", bytes: [0xce, 0xfa, 0xed, 0xfe] },
  { label: "Mach-O executable", bytes: [0xcf, 0xfa, 0xed, 0xfe] },
  { label: "Java class / Mach-O fat", bytes: [0xca, 0xfe, 0xba, 0xbe] },
  { label: "PDF", bytes: [0x25, 0x50, 0x44, 0x46] },
  { label: "ZIP / Office archive", bytes: [0x50, 0x4b, 0x03, 0x04] },
  { label: "OLE container (e.g. Outlook .msg)", bytes: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1] },
  { label: "PNG image", bytes: [0x89, 0x50, 0x4e, 0x47] },
  { label: "JPEG image", bytes: [0xff, 0xd8, 0xff] },
  { label: "GIF image", bytes: [0x47, 0x49, 0x46, 0x38] },
  { label: "gzip archive", bytes: [0x1f, 0x8b] },
];

const isBinaryByte = (b: number): boolean => (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b === 0x7f;

/** Returns a static label for a known non-text signature, else null. */
export function detectBinarySignature(bytes: Uint8Array): string | null {
  const probe = Math.min(bytes.length, 64);
  let hasBinary = false;
  for (let i = 0; i < probe; i++) if (isBinaryByte(bytes[i] ?? 0) || (bytes[i] ?? 0) >= 0x80) hasBinary = true;
  for (const sig of SIGNATURES) {
    if (sig.bytes.length > bytes.length) continue;
    let match = true;
    for (let i = 0; i < sig.bytes.length; i++) {
      if (bytes[i] !== sig.bytes[i]) { match = false; break; }
    }
    if (match && (!sig.needsBinaryEvidence || hasBinary)) return sig.label;
  }
  return null;
}

export function hasUtf16Bom(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff));
}

export function hasNullByte(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) if (bytes[i] === 0) return true;
  return false;
}

/** True when more than 2% of bytes are control characters other than TAB/CR/LF. */
export function looksBinaryBytes(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return false;
  let n = 0;
  for (let i = 0; i < bytes.length; i++) if (isBinaryByte(bytes[i] ?? 0)) n++;
  return n > 0 && n / bytes.length > 0.02;
}

export function looksBinaryText(text: string): boolean {
  if (text.length === 0) return false;
  let n = 0;
  for (let i = 0; i < text.length; i++) if (isBinaryByte(text.charCodeAt(i))) n++;
  return n > 0 && n / text.length > 0.02;
}
