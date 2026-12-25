const isWsp = (c: number): boolean => c === 0x20 || c === 0x09;

/** Trim SP/HTAB only (RFC 5322 WSP), unlike String.trim which also strips Unicode spaces. */
export function trimWsp(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && isWsp(s.charCodeAt(a))) a++;
  while (b > a && isWsp(s.charCodeAt(b - 1))) b--;
  return s.slice(a, b);
}

/** RFC 5322 §2.2.3 unfolding: remove CRLF, LF or bare CR that is followed by WSP. */
export const unfold = (raw: string): string => raw.replace(/(?:\r\n|\r|\n)(?=[ \t])/g, "");

export function lowerAscii(s: string): string {
  return s.toLowerCase();
}
