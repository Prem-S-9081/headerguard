const MONTHS = new Map<string, number>([
  ["jan", 0], ["feb", 1], ["mar", 2], ["apr", 3], ["may", 4], ["jun", 5],
  ["jul", 6], ["aug", 7], ["sep", 8], ["oct", 9], ["nov", 10], ["dec", 11],
]);
/** RFC 5322 §4.3 obsolete zone names, in minutes. Anything else is treated as unknown. */
const ZONES = new Map<string, number>([
  ["ut", 0], ["gmt", 0], ["z", 0], ["est", -300], ["edt", -240], ["cst", -360],
  ["cdt", -300], ["mst", -420], ["mdt", -360], ["pst", -480], ["pdt", -420],
]);

const DATE_RE = /^(?:[A-Za-z]{3},\s?)?(\d{1,2})\s([A-Za-z]{3})\s(\d{2,4})\s(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s([+-]\d{4}|[A-Za-z]{1,5}))?$/;
const pad = (n: number, w = 2): string => String(n).padStart(w, "0");

/** Returns an ISO-8601 string with offset, or null if the value is not a valid RFC 5322 date. */
export function parseRfc5322Date(input: string): string | null {
  let s = input.trim();
  if (s.length === 0 || s.length > 120) return null; // gate before regex work: hostile input stays cheap
  s = s.replace(/\([^)]*\)/g, " ").replace(/\s+/g, " ").trim();
  const m = DATE_RE.exec(s);
  if (!m) return null;
  const day = Number(m[1]);
  const month = MONTHS.get((m[2] ?? "").toLowerCase());
  let year = Number(m[3]);
  const yl = (m[3] ?? "").length;
  if (yl === 2) year += year < 50 ? 2000 : 1900;
  else if (yl === 3) year += 1900;
  const hh = Number(m[4]);
  const mm = Number(m[5]);
  const ss = m[6] === undefined ? 0 : Number(m[6]);
  if (month === undefined || year < 1900 || hh > 23 || mm > 59 || ss > 59) return null;
  const check = new Date(Date.UTC(year, month, day));
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month || check.getUTCDate() !== day) return null;

  let offsetMin: number;
  const z = m[7];
  if (z === undefined) return null; // a date without a zone cannot be placed on a timeline
  if (/^[+-]\d{4}$/.test(z)) {
    const oh = Number(z.slice(1, 3));
    const om = Number(z.slice(3, 5));
    if (oh > 23 || om > 59) return null;
    offsetMin = (z.startsWith("-") ? -1 : 1) * (oh * 60 + om);
  } else {
    const known = ZONES.get(z.toLowerCase());
    if (known === undefined) return null;
    offsetMin = known;
  }
  const sign = offsetMin < 0 ? "-" : "+";
  const abs = Math.abs(offsetMin);
  return `${pad(year, 4)}-${pad(month + 1)}-${pad(day)}T${pad(hh)}:${pad(mm)}:${pad(ss)}${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}
