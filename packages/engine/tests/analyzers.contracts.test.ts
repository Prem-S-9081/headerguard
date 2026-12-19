import { expect, it } from "vitest";
import { analyzeEmailInput, AuthenticationFindingSchema, RoutingHopSchema } from "../src";
import { raw, SAMPLE_HEADERS } from "./helpers";
it("validates outputs and exact evidence", () => {
  const r = analyzeEmailInput(raw(SAMPLE_HEADERS));
  if (!r.ok) throw new Error(r.error.code);
  const check = (e: {headerIndex: number; headerName: string; rawValue: string}) => {
    const h = r.value.parsed.headers.find(h => h.index === e.headerIndex);
    expect(h).toBeDefined();
    expect(e.headerName).toBe(h?.name);
    expect(e.rawValue).toBe(h?.rawValue);
  };
  expect(r.value.routing.length).toBeGreaterThan(0);
  expect(r.value.authentication.length).toBeGreaterThan(0);
  for (const h of r.value.routing) { expect(RoutingHopSchema.safeParse(h).success).toBe(true); check(h.evidence); }
  for (const f of r.value.authentication) {
    expect(AuthenticationFindingSchema.safeParse(f).success).toBe(true);
    expect(AuthenticationFindingSchema.safeParse({...f, independentlyVerified: true}).success).toBe(false);
    expect(AuthenticationFindingSchema.safeParse({...f, provenance: "verified"}).success).toBe(false);
    expect(AuthenticationFindingSchema.safeParse({...f, evidence: []}).success).toBe(false);
    f.evidence.forEach(check);
  }
});
