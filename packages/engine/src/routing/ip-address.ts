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

/** Canonical comparison key, not an ownership or routability assertion. */
export function ipComparisonKey(input: string): string | null {
  if (isIPv4(input)) return `v4:${input}`;
  if (!isIPv6(input)) return null;
  let value = input;
  if (value.includes(".")) {
    const index = value.lastIndexOf(":");
    const bytes = value.slice(index + 1).split(".").map(Number);
    value = value.slice(0, index + 1) + ((bytes[0]! << 8) | bytes[1]!).toString(16) + ":" + ((bytes[2]! << 8) | bytes[3]!).toString(16);
  }
  const halves = value.split("::");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const groups = halves.length === 2 ? [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right] : left;
  return "v6:" + groups.map(group => parseInt(group, 16).toString(16)).join(":");
}
