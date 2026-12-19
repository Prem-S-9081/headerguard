export function isIPv4(s: string): boolean {
  const parts = s.split(".");
  return parts.length === 4 && parts.every(p => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

export function isIPv6(input: string): boolean {
  let s = input;
  if (s.includes(".")) {
    const i = s.lastIndexOf(":");
    if (i < 0 || !isIPv4(s.slice(i + 1))) return false;
    s = s.slice(0, i + 1) + "0:0";
  }
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap(h => h === "" ? [] : h.split(":"));
  return groups.every(g => /^[0-9a-f]{1,4}$/i.test(g)) &&
    (halves.length === 2 ? groups.length < 8 : groups.length === 8);
}

export function extractIp(s: string): string | null {
  for (const m of s.matchAll(/\[([^\]\r\n]{1,64})\]/g)) {
    const ip = (m[1] ?? "").replace(/^IPv6:/i, "");
    if (isIPv4(ip) || isIPv6(ip)) return ip;
  }
  return null;
}
