import { LIMITS } from "./limits";

/** Count compact JSON UTF-8 bytes without allocating the full serialized report.
 * Only plain, acyclic JSON data produced by the engine/schema is supported. */
export function fitsReportBudget(value: unknown, limit: number = LIMITS.MAX_REPORT_BYTES): boolean {
  let remaining = limit;
  const charge = (n: number): boolean => (remaining -= n) >= 0;
  function scalar(v: string | number | boolean | null): boolean {
    const encoded = JSON.stringify(v);
    // JSON.stringify already escapes lone surrogates and control characters.
    // Count UTF-16 code units directly, combining valid surrogate pairs.
    let bytes = encoded.length;
    if (bytes > remaining) return false;
    for (let i = 0; i < encoded.length; i++) {
      const unit = encoded.charCodeAt(i);
      if (unit <= 0x7f) continue;
      if (unit <= 0x7ff) bytes += 1;
      else if (unit >= 0xd800 && unit <= 0xdbff &&
        i + 1 < encoded.length &&
        encoded.charCodeAt(i + 1) >= 0xdc00 &&
        encoded.charCodeAt(i + 1) <= 0xdfff) {
        bytes += 2;
        i++;
      } else bytes += 2;
      if (bytes > remaining) return false;
    }
    return charge(bytes);
  }
  function visit(v: unknown, depth: number): boolean {
    if (depth > 32) return false;
    if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") return scalar(v);
    if (Array.isArray(v)) {
      if (!charge(2)) return false;
      for (let i = 0; i < v.length; i++) {
        if ((i > 0 && !charge(1)) || !visit(v[i] ?? null, depth + 1)) return false;
      }
      return true;
    }
    if (typeof v !== "object") return false;
    if (!charge(2)) return false;
    let first = true;
    for (const [key, item] of Object.entries(v)) {
      if (item === undefined) continue;
      if ((!first && !charge(1)) || !scalar(key) || !charge(1) || !visit(item, depth + 1)) return false;
      first = false;
    }
    return true;
  }
  return visit(value, 0);
}
