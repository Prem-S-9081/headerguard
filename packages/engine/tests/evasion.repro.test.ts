/** Reproducers for the Phase 4 re-test. Drop into packages/engine/tests/.
 *  Each test states the behaviour you want, so it FAILS until the issue is fixed. */
import { describe, expect, it } from "vitest";
import { analyzeEmailInput } from "../src";

const base = "From: ceo@bank.com\r\n";
const run = (text: string) => analyzeEmailInput({ kind: "raw-headers", text });
const rules = (text: string) => {
  const r = run(text);
  return r.ok ? r.value.findings.map(f => f.ruleId) : [r.error.code];
};

describe("analysis evasion", () => {
  it("1. still analyzes a small message with long To and Cc lists", () => {
    const list = `"${"漢".repeat(2000)}" <a@x.io>,` + Array(199).fill("b@x.io").join(",");
    expect(run(`${base}To: ${list}\r\nCc: ${list}\r\n`).ok).toBe(true);
  });
  it("2a. flags a foreign domain hidden second in Reply-To", () => {
    expect(rules(`${base}Reply-To: ceo@bank.com, x@evil.com\r\n`)).toContain("DET-002");
  });
  it("2b. flags two mailboxes in one From", () => {
    expect(rules("From: ceo@bank.com, x@evil.com\r\n").length).toBeGreaterThan(0);
  });
  it("3. compares Reply-To when the From domain is non-ASCII", () => {
    expect(rules("From: ceo@b\u0430nk.com\r\nReply-To: x@evil.com\r\n")).toContain("DET-002");
  });
  it("4. says so when headers were cut off", () => {
    const r = run("X-j: 1\r\n".repeat(1000) + base);
    expect(r.ok && r.value.limitations.join(" ")).toMatch(/truncat|not parsed|header limit/i);
  });
  it("5. keeps bidi detection when one byte is invalid UTF-8", () => {
    const bytes = new Uint8Array(Buffer.concat([
      Buffer.from('From: "\u202Egnp.exe" <a@bank.com>\r\n', "utf8"),
      Buffer.from("X-z: \xff\r\n", "latin1"),
    ]));
    const r = analyzeEmailInput({ kind: "eml", fileName: "a.eml", bytes });
    expect(r.ok && r.value.findings.map(f => f.ruleId)).toContain("DET-014");
  });
  it("6. flags an address spoof inside the display name", () => {
    expect(rules('From: "CEO <ceo@bank.com>" <x@evil.com>\r\n')).toContain("DET-008");
  });
});
