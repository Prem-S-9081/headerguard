import { describe, expect, it } from "vitest";
import { analyzeEmailInput, LIMITS } from "../src";
import { raw, crlf } from "./helpers";
function run(lines: string[]) {
  const r = analyzeEmailInput(raw(crlf(["From: a@example.com", ...lines])));
  if (!r.ok) throw new Error("Analysis failed");
  return r.value;
}
describe("routing", () => {
  it("reverses trace order and extracts IPs, TLS and negative delay", () => {
    const r = run(["Received: from b ([IPv6:2001:db8::1]) by c with ESMTPS; 1 Jan 2024 09:00:00 +0000", "Received: from a ([192.0.2.1]) by b with SMTP; 1 Jan 2024 10:00:00 +0000"]);
    expect(r.routing.map(h => h.ipAddress)).toEqual(["192.0.2.1", "2001:db8::1"]);
    expect(r.routing.map(h => h.encryption)).toEqual(["unknown", "tls-reported"]);
    expect(r.routing[1]?.delayMs).toBe(-3600000);
    expect(r.routing[1]?.issues.join(" ")).toContain("clock skew");
    expect(r.routing[0]?.evidence.rawValue).toBe(r.parsed.headers[2]?.rawValue);
  });
  it("handles missing dates and malformed trace", () => {
    const r = run(["Received: broken ("]);
    expect(r.routing[0]?.timestamp).toBeNull();
    expect(r.routing[0]?.issues.length).toBeGreaterThan(0);
  });
  it("bounds hops", () => {
    expect(run(Array.from({ length: LIMITS.MAX_HOPS + 1 }, () => "Received: by mx")).routing).toHaveLength(LIMITS.MAX_HOPS);
  });
});
