export interface HeaderLineParts {
  /** Field name with any obsolete whitespace before the colon removed. */
  readonly name: string;
  /** Index of the first character after the colon. */
  readonly valueStart: number;
  readonly hadWhitespaceBeforeColon: boolean;
}

/**
 * RFC 5322 field-name = 1*ftext (printable US-ASCII except ':'). The obsolete syntax
 * (obs-optional) allows WSP before the colon, so that form is accepted and flagged.
 * Linear time: no regular expressions.
 */
export function parseHeaderLine(line: string): HeaderLineParts | null {
  const colon = line.indexOf(":");
  if (colon <= 0) return null;
  let nameEnd = colon;
  while (nameEnd > 0 && (line.charCodeAt(nameEnd - 1) === 0x20 || line.charCodeAt(nameEnd - 1) === 0x09)) nameEnd--;
  if (nameEnd === 0) return null;
  for (let i = 0; i < nameEnd; i++) {
    const c = line.charCodeAt(i);
    if (c < 33 || c > 126) return null;
  }
  return { name: line.slice(0, nameEnd), valueStart: colon + 1, hadWhitespaceBeforeColon: nameEnd !== colon };
}

export const isHeaderFieldLine = (line: string): boolean => parseHeaderLine(line) !== null;
export const isMboxFromLine = (line: string): boolean => line.startsWith("From ") && !isHeaderFieldLine(line);
