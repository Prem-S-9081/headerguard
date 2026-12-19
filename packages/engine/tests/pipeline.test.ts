import { expect, it } from "vitest";
import { analyzeEmailInput, parseEmailInput } from "../src";
import { raw, eml, SAMPLE_HEADERS } from "./helpers";
it("rejects invalid input safely", () => {
  expect(analyzeEmailInput(null).ok).toBe(false);
  expect(parseEmailInput(null).ok).toBe(false);
});
it("equivalent raw and EML analyzer output", () => {
  const a = analyzeEmailInput(raw(SAMPLE_HEADERS));
  const b = analyzeEmailInput(eml(SAMPLE_HEADERS + "\r\nbody"));
  if (!a.ok || !b.ok) throw new Error("Analysis failed");
  expect(a.value.routing).toEqual(b.value.routing);
  expect(a.value.authentication).toEqual(b.value.authentication);
});
it("empty analyzer results for ordinary headers", () => {
  const r = analyzeEmailInput(raw("From: a@example.com\r\nSubject: hello\r\n"));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.routing).toEqual([]);
  expect(r.value.authentication).toEqual([]);
  expect(r.value.limitations.length).toBeGreaterThan(0);
});
