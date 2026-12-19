import { afterEach, expect, it, vi } from "vitest";
import { LIMITS } from "../src/limits";
import { VendorObservationSchema, MetadataAnalysisSchema } from "../src/schemas";
import { analyzeEmailInput, parseEmailInput } from "../src/pipeline";
import { validateInput } from "../src/input/handler";
import { extractAddresses } from "../src/parser/addresses";
import { IssueSink } from "../src/parser/issues";
import { analyzeRouting } from "../src/routing";
import * as parser from "../src/parser/parse";
import { raw, eml, SAMPLE_HEADERS } from "./helpers";

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });
const evidence = { headerIndex: 0, headerName: "X-Test", rawValue: "test", note: null };
const trust = { level: "indeterminate", basis: "Reported only" };
const vendor = { vendor: "unknown", evidence, trust, status: "parsed", fields: {}, source: null };
const metadata = { category: "mime", evidence, trust, status: "opaque", value: null };
const checkMetadata = (observation: unknown) => MetadataAnalysisSchema.safeParse({ observations: [observation], limitations: [] }).success;

it("enforces vendor property count at the exact boundary", () => {
  const fields = Object.fromEntries(Array.from({ length: LIMITS.MAX_AUTH_PROPERTIES }, (_, i) => [`p${i}`, "value"]));
  expect(VendorObservationSchema.safeParse({ ...vendor, fields }).success).toBe(true);
  expect(VendorObservationSchema.safeParse({ ...vendor, fields: { ...fields, extra: "value" } }).success).toBe(false);
});
it("rejects structured assertions in nonparsed vendor observations", () => {
  for (const status of ["opaque", "malformed"]) {
    expect(VendorObservationSchema.safeParse({ ...vendor, status }).success).toBe(true);
    expect(VendorObservationSchema.safeParse({ ...vendor, status, fields: { verdict: "safe" } }).success).toBe(false);
  }
});
it("rejects contradictory metadata status and value combinations", () => {
  expect(checkMetadata(metadata)).toBe(true);
  expect(checkMetadata({ ...metadata, fields: {} })).toBe(true);
  expect(checkMetadata({ ...metadata, fields: { charset: "utf-8" } })).toBe(false);
  expect(checkMetadata({ ...metadata, value: "claimed" })).toBe(false);
  expect(checkMetadata({ ...metadata, status: "reported" })).toBe(false);
  expect(checkMetadata({ ...metadata, status: "reported", value: "claimed" })).toBe(true);
});
it("rejects invalid parsed output in the full analysis path", () => {
  const input = raw(SAMPLE_HEADERS);
  const parsed = parseEmailInput(input);
  if (!parsed.ok) throw new Error(parsed.error.code);
  vi.spyOn(parser, "parseHeaderBlock").mockReturnValue({ ...parsed.value, headers: [{ ...parsed.value.headers[0]!, index: -1 }] });
  expect(analyzeEmailInput(input)).toMatchObject({ ok: false, error: { code: "INTERNAL_ERROR" } });
});
it("fails safely without crypto and accepts explicit report metadata", () => {
  vi.stubGlobal("crypto", undefined);
  expect(analyzeEmailInput(raw(SAMPLE_HEADERS))).toMatchObject({ ok: false, error: { code: "ENVIRONMENT_UNSUPPORTED" } });
  expect(analyzeEmailInput(raw(SAMPLE_HEADERS), { reportId: "hg-0123456789abcdef0123456789abcdef", generatedAt: "2024-01-01T00:00:00.000Z" }).ok).toBe(true);
});
it("ignores absent address header indexes without fabricating evidence", () => {
  const sink = new IssueSink();
  expect(extractAddresses([], [0, 999], sink)).toEqual([]);
  expect(sink.items).toEqual([]);
});
it("does not infer a transit delay across a missing timestamp", () => {
  const parsed = parseEmailInput(raw("From: a@example.com\nReceived: by newest; 1 Jan 2024 10:00:00 +0000\nReceived: by middle\nReceived: by oldest; 1 Jan 2024 09:00:00 +0000"));
  if (!parsed.ok) throw new Error(parsed.error.code);
  const result = analyzeRouting(parsed.value);
  expect(result.hops).toHaveLength(3);
  expect(result.hops.every(h => h.delayMs === null)).toBe(true);
});
it("returns a controlled error when input access throws", () => {
  const input = { get kind(): string { throw new Error("private input"); } };
  expect(validateInput(input)).toEqual({ ok: false, error: { code: "INTERNAL_ERROR", message: "The message could not be analyzed safely." } });
});
it("fails safely when the runtime text decoder is unavailable", () => {
  const input = eml("From: a@example.com\r\n");
  vi.stubGlobal("TextDecoder", undefined);
  expect(validateInput(input)).toMatchObject({ ok: false, error: { code: "ENVIRONMENT_UNSUPPORTED" } });
});
