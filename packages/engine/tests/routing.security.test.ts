import { expect, it } from "vitest";
import { isIPv4, isIPv6, extractIp } from "../src/routing/ip-address";
import { analyzeEmailInput } from "../src";
import { raw, crlf } from "./helpers";

it.each(["256.0.0.1", "01.2.3.4", "1.2.3", "1.2.3.-1"])("rejects IPv4 %s", ip => expect(isIPv4(ip)).toBe(false));
it.each(["::", "::ffff:192.0.2.1", "2001:db8:0:0:0:0:0:1"])("accepts IPv6 %s", ip => expect(isIPv6(ip)).toBe(true));
it.each(["1::2::3", "1:2:3", "::ffff:999.0.0.1", "192.0.2.1", "1:2:3:4:5:6:7:8::", ":::1"])("rejects IPv6 %s", ip => expect(isIPv6(ip)).toBe(false));
it("skips invalid address literals", () => expect(extractIp("[999.1.1.1] [192.0.2.1]")).toBe("192.0.2.1"));
it("preserves duplicate trace evidence and does not infer TLS from comments", () => {
  const line = "Received: from a (with ESMTPS) by b with SMTP; 1 Jan 2024 10:00:00 +0000";
  const r = analyzeEmailInput(raw(crlf([line, line, "From: a@example.com"])));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.routing.map(h => h.headerIndex)).toEqual([1, 0]);
  for (const h of r.value.routing) {
    expect(h.encryption).toBe("unknown");
    expect(h.trust.level).toBe("indeterminate");
  }
});
it("does not bridge a missing timestamp", () => {
  const r = analyzeEmailInput(raw(crlf(["Received: by c; 1 Jan 2024 12:00:00 +0000", "Received: by b", "Received: by a; 1 Jan 2024 10:00:00 +0000", "From: a@example.com"])));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.routing.map(h => h.delayMs)).toEqual([null, null, null]);
});
it("calculates timezone-aware delay", () => {
  const r = analyzeEmailInput(raw(crlf(["Received: by b; 1 Jan 2024 12:01:00 +0200", "Received: by a; 1 Jan 2024 10:00:00 +0000", "From: a@example.com"])));
  if (!r.ok) throw new Error(r.error.code);
  expect(r.value.routing[1]?.delayMs).toBe(60000);
});
