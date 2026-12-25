import { afterEach, expect, it, vi } from "vitest";
import * as postal from "postal-mime";
import { LIMITS } from "../src/limits";
import { extractAddresses } from "../src/parser/addresses";
import { IssueSink } from "../src/parser/issues";
import { parseEmailInput } from "../src/pipeline";
import { analyzeRouting } from "../src/routing";
import { analyzeAuthentication } from "../src/authentication/analyzer";
import { validateInput } from "../src/input/handler";
import { domain, scan } from "../src/shared/header-syntax";
import { eml, raw } from "./helpers";

vi.mock("postal-mime", async (importOriginal) => {
  const actual = await importOriginal<typeof import("postal-mime")>();
  return { ...actual, addressParser: vi.fn(actual.addressParser) };
});

const mockedAddressParser = vi.mocked(postal.addressParser);
afterEach(() => {
  mockedAddressParser.mockReset();
  vi.restoreAllMocks();
});
const header = { index: 0, name: "From", normalizedName: "from", rawValue: "a@example.com", unfoldedValue: "a@example.com", decodedValue: null };

it("contains address parser exceptions without exposing exception details", () => {
  mockedAddressParser.mockImplementation(() => { throw new Error("private parser details"); });
  const sink = new IssueSink();
  expect(extractAddresses([header], [0], sink)).toEqual([]);
  expect(sink.items).toEqual([{ code: "unparseable-address", message: 'Could not parse addresses in "From".', headerIndex: 0 }]);
});

it("bounds nested address groups returned by the dependency", () => {
  const nested = { group: [{ group: [{ group: [{ group: [{ address: "hidden@example.com" }] }] }] }] };
  mockedAddressParser.mockReturnValue([nested, { address: "visible@example.com", name: "Visible" }] as unknown as ReturnType<typeof postal.addressParser>);
  const sink = new IssueSink();
  expect(extractAddresses([header], [0], sink).map(a => a.address)).toEqual(["visible@example.com"]);
});

it("does not emit nonfinite transit delays when runtime date conversion fails", () => {
  const parsed = parseEmailInput(raw("From: a@example.com\nReceived: by newest; 1 Jan 2024 10:00:00 +0000\nReceived: by oldest; 1 Jan 2024 09:00:00 +0000"));
  if (!parsed.ok) throw new Error(parsed.error.code);
  vi.spyOn(Date, "parse").mockReturnValue(NaN);
  const result = analyzeRouting(parsed.value);
  expect(result.hops).toHaveLength(2);
  expect(result.hops.every(h => h.timestamp?.iso && h.delayMs === null)).toBe(true);
});

it("rejects decoded EML headers above the character cap even below the byte cap", () => {
  const text = "Subject: " + "a".repeat(LIMITS.MAX_HEADER_TEXT_CHARS);
  expect(text.length).toBeLessThan(LIMITS.MAX_HEADER_BLOCK_BYTES);
  expect(validateInput(eml(text))).toMatchObject({ ok: false, error: { code: "HEADER_BLOCK_TOO_LARGE" } });
});

it("excludes LF-delimited bodies and rejects empty EML header blocks", () => {
  expect(validateInput(eml("\n\nFrom: a@example.com"))).toMatchObject({ ok: false, error: { code: "EMPTY_INPUT" } });
  const result = validateInput(eml("From: a@example.com\n\nprivate body\u0000"));
  expect(result).toMatchObject({ ok: true, value: { headerText: "From: a@example.com\n", bodyIgnored: true } });
});

it("rejects an isolated mbox marker without a header", () => {
  expect(validateInput(raw("From sender@example.com"))).toMatchObject({ ok: false, error: { code: "NOT_RFC822" } });
});

it("omits oversized authentication property names without upgrading trust", () => {
  const key = "x".repeat(LIMITS.MAX_FIELD_CHARS + 1);
  const parsed = parseEmailInput(raw(`From: a@example.com\nAuthentication-Results: mx.example; spf=pass ${key}=value smtp.mailfrom=example.com`));
  if (!parsed.ok) throw new Error(parsed.error.code);
  const result = analyzeAuthentication(parsed.value);
  expect(result.findings).toHaveLength(1);
  expect(result.findings[0]).toMatchObject({ reportedResult: "pass", independentlyVerified: false, trust: { level: "indeterminate" }, properties: { "smtp.mailfrom": "example.com" } });
  expect(Object.keys(result.findings[0]!.properties)).toEqual(["smtp.mailfrom"]);
  expect(result.diagnostics).toContainEqual({ headerIndex: 1, kind: "malformed-or-incomplete" });
});

it("rejects malformed delimiters and invalid mailbox identities conservatively", () => {
  for (const text of ["a[[b]]", "a]", "a)", '"unterminated', "a(comment"]) expect(scan(text).malformed).toBe(true);
  expect(scan('a(comment\\) text); "b;c"; [d;e]').parts).toEqual(["a", '"b;c"', "[d;e]"]);
  expect(domain("<a@EXAMPLE.COM>")).toBe("example.com");
  for (const value of ["a..b@example.com", "a@b@example.com", "a".repeat(65) + "@example.com", "-bad.example", "a@bad..example"]) expect(domain(value)).toBeNull();
});

it("rejects malformed dependency mailbox domains and preserves missing-address diagnostics", () => {
  mockedAddressParser.mockReturnValue([{ address: "a@bad domain" }, { name: "Missing" }] as unknown as ReturnType<typeof postal.addressParser>);
  const sink = new IssueSink();
  const result = extractAddresses([header], [0], sink);
  expect(result.map(a => [a.localPart, a.domain])).toEqual([[null, null], [null, null]]);
  expect(sink.items.map(i => [i.code, i.headerIndex])).toEqual([["unparseable-address", 0], ["unparseable-address", 0]]);
});

it("excludes raw text bodies before binary checks and rejects binary EML headers", () => {
  expect(validateInput(raw("From: a@example.com\n\nprivate\u0000"))).toMatchObject({ ok: true, value: { headerText: "From: a@example.com\n", bodyIgnored: true } });
  expect(validateInput(eml("Subject: " + "\u0001".repeat(40)))).toMatchObject({ ok: false, error: { code: "BINARY_CONTENT" } });
});

it("handles separated authentication property assignments without establishing trust", () => {
  const parsed = parseEmailInput(raw("Authentication-Results: mx.example; spf=pass smtp.mailfrom =example.com"));
  if (!parsed.ok) throw new Error(parsed.error.code);
  expect(analyzeAuthentication(parsed.value).findings).toMatchObject([{ reportedResult: "pass", independentlyVerified: false, trust: { level: "indeterminate" }, identities: { mailFromDomain: "example.com" } }]);
});
