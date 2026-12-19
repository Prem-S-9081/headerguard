import { afterEach, expect, it, vi } from "vitest";
import { analyzeEmailInput, parseEmailInput } from "../src/pipeline";
import * as parser from "../src/parser/parse";
import * as routing from "../src/routing";
import * as auth from "../src/authentication";
import { ParsedEmailSchema, RoutingHopSchema, AuthenticationFindingSchema } from "../src/schemas";
import { raw, SAMPLE_HEADERS } from "./helpers";

afterEach(() => { vi.restoreAllMocks(); });
const input = raw(SAMPLE_HEADERS);
const failure = { ok: false, error: { code: "INTERNAL_ERROR", message: "The message could not be analyzed safely." } };
it("contains parser exceptions without exposing sensitive details", () => {
  vi.spyOn(parser, "parseHeaderBlock").mockImplementation(() => { throw new Error("private header"); });
  expect(parseEmailInput(input)).toEqual(failure);
});
it("rejects invalid parser output", () => {
  const parsed = parseEmailInput(input);
  if (!parsed.ok) throw new Error(parsed.error.code);
  const invalid = { ...parsed.value, inputKind: "invalid" };
  expect(ParsedEmailSchema.safeParse(invalid).success).toBe(false);
  vi.spyOn(parser, "parseHeaderBlock").mockReturnValue(invalid as typeof parsed.value);
  expect(parseEmailInput(input)).toEqual(failure);
});
it("contains routing exceptions", () => {
  vi.spyOn(routing, "analyzeRouting").mockImplementation(() => { throw new Error("private trace"); });
  expect(analyzeEmailInput(input)).toEqual(failure);
});
it("rejects invalid routing output", () => {
  const parsed = parseEmailInput(input);
  if (!parsed.ok) throw new Error(parsed.error.code);
  const r = routing.analyzeRouting(parsed.value);
  const hop = r.hops[0];
  if (!hop) throw new Error("Missing fixture hop");
  const invalid = { ...hop, headerIndex: -1 };
  expect(RoutingHopSchema.safeParse(invalid).success).toBe(false);
  vi.spyOn(routing, "analyzeRouting").mockReturnValue({ ...r, hops: [invalid] });
  expect(analyzeEmailInput(input)).toEqual(failure);
});
it("rejects authentication output without evidence", () => {
  const parsed = parseEmailInput(input);
  if (!parsed.ok) throw new Error(parsed.error.code);
  const a = auth.analyzeAuthentication(parsed.value);
  const finding = a.findings[0];
  if (!finding) throw new Error("Missing fixture finding");
  const invalid = { ...finding, evidence: [] };
  expect(AuthenticationFindingSchema.safeParse(invalid).success).toBe(false);
  vi.spyOn(auth, "analyzeAuthentication").mockReturnValue({ ...a, findings: [invalid] });
  expect(analyzeEmailInput(input)).toEqual(failure);
});
