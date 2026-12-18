import PostalMime from "postal-mime";
import { describe, expect, it } from "vitest";
import { LIMITS, ParsedEmailSchema, parseEmailInput, parseRfc5322Date, type ParsedEmail } from "../src";
import { SAMPLE_HEADERS, crlf, eml, raw } from "./helpers";

function parse(input: unknown): ParsedEmail {
  const r = parseEmailInput(input);
  if (!r.ok) throw new Error("unexpected rejection: " + r.error.code);
  return r.value;
}
const names = (p: ParsedEmail) => p.headers.map((h) => h.normalizedName);
const issueCodes = (p: ParsedEmail) => p.issues.map((i) => i.code);

describe("parser: normalization and evidence", () => {
  const p = parse(raw(SAMPLE_HEADERS));
  it("produces output that satisfies the shared ParsedEmail schema", () => {
    expect(ParsedEmailSchema.safeParse(p).success).toBe(true);
  });
  it("extracts the required fields", () => {
    expect(p.from[0]).toMatchObject({ displayName: "Éric", address: "eric@A.Example", localPart: "eric", domain: "a.example" });
    expect(p.to.map((a) => a.address)).toEqual(["jane@corp.example", "bob@corp.example"]);
    expect(p.to[0]?.displayName).toBe("Doe, Jane");
    expect(p.cc).toEqual([]); // empty group yields no addresses
    expect(p.replyTo[0]?.domain).toBe("other.example");
    expect(p.returnPath[0]?.address).toBe("bounce@a.example");
    expect(p.subject).toEqual({ raw: "Quarterly  report", decoded: "Quarterly  report" });
    expect(p.date).toEqual({ raw: "Mon, 1 Jan 2024 09:58:00 +0000 (UTC)", iso: "2024-01-01T09:58:00+00:00" });
    expect(p.messageId).toBe("<abc123@a.example>");
  });
  it("indexes Microsoft, ARC, SPF and DKIM headers without interpreting them", () => {
    for (const n of ["x-forefront-antispam-report", "x-microsoft-antispam", "x-ms-exchange-organization-scl", "x-ms-exchange-organization-authas",
      "arc-seal", "arc-message-signature", "arc-authentication-results", "received-spf", "dkim-signature"])
      expect(p.headerIndexByName[n]?.length, n).toBe(1);
  });
  it("preserves duplicate headers in exact top-to-bottom order", () => {
    expect(p.headerIndexByName["received"]).toEqual([0, 2]);
    expect(p.headerIndexByName["authentication-results"]).toEqual([1, 3]);
    expect(p.headers[1]?.rawValue).toContain("mx1.example.net");
    expect(p.headers[3]?.rawValue).toContain("fake.example");
    expect(p.headers.map((h) => h.index)).toEqual(p.headers.map((_, i) => i));
  });
  it("keeps original name casing and the raw value; normalizes only for lookup", () => {
    const q = parse(raw("X-MiXeD-Case:   spaced value  \r\nFrom: a@b.example\r\n"));
    expect(q.headers[0]).toMatchObject({ name: "X-MiXeD-Case", normalizedName: "x-mixed-case", rawValue: "   spaced value  ", unfoldedValue: "spaced value" });
  });
  it("header-only paste and full .eml give identical headers", () => {
    const a = parse(raw(SAMPLE_HEADERS));
    const b = parse(eml(SAMPLE_HEADERS + "\r\nBody: not a header\r\n"));
    expect(b.headers).toEqual(a.headers);
    expect(b.inputKind).toBe("eml");
  });
  it("accepts a bare-LF paste and reports missing expected headers instead of failing", () => {
    const q = parse(raw("Subject: hi\nX-Test: 1\n"));
    expect(q.headers).toHaveLength(2);
    expect(issueCodes(q)).toContain("missing-expected-header");
  });
});

describe("parser: folding", () => {
  it("unfolds for analysis but keeps the original folded text and EOLs as raw evidence", () => {
    const q = parse(raw(crlf(["Subject: line one", "\tline two", "  line three", "From: a@b.example"])));
    const s = q.headers[0]!;
    expect(s.rawValue).toBe(" line one\r\n\tline two\r\n  line three");
    expect(s.unfoldedValue).toBe("line one\tline two  line three");
  });
  it("handles folding inside structured headers (Authentication-Results)", () => {
    const q = parse(raw(crlf(["Authentication-Results: mx.example.net;", " spf=pass smtp.mailfrom=a.example;", " dkim=fail header.d=a.example", "From: a@b.example"])));
    expect(q.headers[0]?.unfoldedValue).toBe("mx.example.net; spf=pass smtp.mailfrom=a.example; dkim=fail header.d=a.example");
  });
});

describe("parser: malformed input is reported, never silently dropped", () => {
  it("flags non-header lines and orphan continuations", () => {
    const q = parse(raw(crlf(["From: a@b.example", "this line has no colon", "Subject: ok", "To: c@d.example"])));
    expect(names(q)).toEqual(["from", "subject", "to"]);
    expect(q.issues.some((i) => i.code === "malformed-header-line" && i.message.includes("this line has no colon"))).toBe(true);
    // a continuation after a malformed line must not attach to the header before it
    const r = parse(raw(crlf(["From: a@b.example", "garbage", " continued?", "Subject: ok"])));
    expect(r.headers[0]?.rawValue).toBe(" a@b.example");
    expect(r.issues.filter((i) => i.code === "malformed-header-line").length).toBeGreaterThanOrEqual(2);
  });
  it("accepts obsolete 'Name : value' (which PostalMime silently drops) and flags it", () => {
    const q = parse(raw("X-Weird : spaced name\r\nFrom: a@b.example\r\n"));
    expect(q.headers[0]).toMatchObject({ name: "X-Weird", unfoldedValue: "spaced name" });
    expect(q.issues.some((i) => i.message.includes("whitespace before colon"))).toBe(true);
  });
  it("flags duplicate singleton headers and uses the first", () => {
    const q = parse(raw(crlf(["From: a@b.example", "From: attacker@evil.example", "Date: Mon, 1 Jan 2024 10:00:00 +0000", "Message-ID: <1@x>"])));
    expect(q.from.map((a) => a.address)).toEqual(["a@b.example", "attacker@evil.example"]); // both visible
    expect(issueCodes(q)).toContain("duplicate-singleton-header");
  });
  it("flags bare CR characters", () => {
    expect(parse(raw("From: a@b.example\rX: y\r\n")).issues.some((i) => i.message.includes("bare CR"))).toBe(true);
  });
  it("flags unparseable dates and addresses but still returns the data", () => {
    const q = parse(raw(crlf(["From: @@", "Date: yesterday-ish", "To: <<<>>>"])));
    expect(issueCodes(q)).toEqual(expect.arrayContaining(["unparseable-date", "unparseable-address"]));
    expect(q.date).toEqual({ raw: "yesterday-ish", iso: null });
    expect(q.from[0]).toMatchObject({ address: "@@", localPart: null, domain: null });
  });
  it("treats a Return-Path of <> as a valid empty address, not an error", () => {
    const q = parse(raw("Return-Path: <>\r\nFrom: a@b.example\r\n"));
    expect(q.returnPath[0]?.address).toBeNull();
    expect(q.issues.filter((i) => i.code === "unparseable-address")).toHaveLength(0);
  });
});

describe("parser: untrusted content stays inert text", () => {
  it("keeps HTML/script in display names as literal text", () => {
    const q = parse(raw('From: "<img src=x onerror=alert(1)>" <a@b.example>\r\n'));
    expect(q.from[0]?.displayName).toBe("<img src=x onerror=alert(1)>");
  });
  it("decodes RFC 2047 names, including non-ASCII and unknown charsets, without throwing", () => {
    const q = parse(raw("From: =?UTF-8?Q?J=C3=BCrgen?= <j@b.example>\r\nTo: =?nonsense-8?Q?abc?= <c@d.example>\r\nSubject: =?UTF-8?B?w4lyaWM=?=\r\n"));
    expect(q.from[0]?.displayName).toBe("Jürgen");
    expect(q.to[0]?.address).toBe("c@d.example");
    expect(q.subject?.decoded).toBe("Éric");
    expect(q.subject?.raw).toBe("=?UTF-8?B?w4lyaWM=?=");
  });
  it("preserves unusual Unicode (bidi override, zero-width, emoji) byte-for-byte", () => {
    const name = "Pay\u202Epal\u200B 💳";
    expect(parse(raw(`From: "${name}" <a@b.example>\r\n`)).from[0]?.displayName).toBe(name);
  });
  it("is safe against prototype-pollution header names", () => {
    const q = parse(raw(crlf(["__proto__: polluted", "constructor: x", "toString: y", "hasOwnProperty: z", "From: a@b.example"])));
    expect(q.headerIndexByName["__proto__"]).toEqual([0]);
    expect(q.headerIndexByName["constructor"]).toEqual([1]);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(Object.getPrototypeOf(q.headerIndexByName)).toBeNull();
  });
  it("never executes or evaluates content (no eval-like surfaces): payload strings are returned verbatim", () => {
    const payload = "${process.exit(1)}`$(touch /tmp/pwn)`{{constructor.constructor('x')()}}";
    expect(parse(raw(`X-Payload: ${payload}\r\nFrom: a@b.example\r\n`)).headers[0]?.unfoldedValue).toBe(payload);
  });
});

describe("parser: resource guards (adversarial)", () => {
  const timed = (f: () => void) => { const t = performance.now(); f(); return performance.now() - t; };

  it("caps thousands of duplicate headers, reports truncation, stays fast", () => {
    const text = Array.from({ length: 5000 }, (_, i) => `Received: from h${i}.example by m${i}.example`).join("\r\n") + "\r\n";
    let p!: ParsedEmail;
    const ms = timed(() => { p = parse(raw(text)); });
    expect(p.headers).toHaveLength(LIMITS.MAX_HEADER_COUNT);
    expect(p.headerIndexByName["received"]).toHaveLength(LIMITS.MAX_HEADER_COUNT);
    expect(issueCodes(p)).toEqual(expect.arrayContaining(["too-many-headers", "truncated-input"]));
    expect(ms).toBeLessThan(1500);
  });
  it("order is preserved at the cap (first headers kept, which are the most recent hops)", () => {
    const text = Array.from({ length: 1500 }, (_, i) => `X-N: ${i}`).join("\n") + "\n";
    const p = parse(raw(text));
    expect(p.headers[0]?.unfoldedValue).toBe("0");
    expect(p.headers.at(-1)?.unfoldedValue).toBe(String(LIMITS.MAX_HEADER_COUNT - 1));
  });
  it("bounds the issue list under a flood of malformed lines", () => {
    const p = parse(raw("From: a@b.example\n" + "garbage line\n".repeat(20000)));
    expect(p.issues.length).toBeLessThanOrEqual(LIMITS.MAX_ISSUES);
    expect(ParsedEmailSchema.safeParse(p).success).toBe(true);
  });
  it("truncates a single huge header value to the limit and flags it", () => {
    const p = parse(raw("X-Big: " + "a".repeat(LIMITS.MAX_HEADER_TEXT_CHARS - 50) + "\r\nFrom: a@b.example\r\n"));
    expect(p.headers[0]?.rawValue.length).toBe(LIMITS.MAX_HEADER_VALUE_CHARS);
    expect(issueCodes(p)).toContain("header-too-long");
    expect(p.headers[1]?.normalizedName).toBe("from");
  });
  it("truncates a huge folded value too", () => {
    const folded = "X-Big: a\r\n" + (" " + "b".repeat(1000) + "\r\n").repeat(200) + "From: a@b.example\r\n";
    const p = parse(raw(folded));
    expect(p.headers[0]!.rawValue.length).toBeLessThanOrEqual(LIMITS.MAX_HEADER_VALUE_CHARS);
    expect(p.headers[1]?.normalizedName).toBe("from");
  });
  it.each([
    ["angle brackets", "<".repeat(60000)],
    ["open parens", "(".repeat(60000)],
    ["quotes", '"'.repeat(60000)],
    ["commas", ",".repeat(60000)],
    ["groups", "a:".repeat(30000)],
    ["many addresses", "<a@b.example>,".repeat(4000)],
    ["encoded-word openers", "=?".repeat(30000)],
  ])("address/decoding stays fast on hostile input: %s", (_n, value) => {
    let p!: ParsedEmail;
    const ms = timed(() => { p = parse(raw(`From: ${value}\r\nSubject: ${value}\r\n`)); });
    expect(ms).toBeLessThan(2000);
    expect(p.from.length).toBeLessThanOrEqual(LIMITS.MAX_ADDRESSES_PER_FIELD);
    expect(ParsedEmailSchema.safeParse(p).success).toBe(true);
  });
  it("date parser rejects hostile whitespace cheaply", () => {
    const ms = timed(() => { parseRfc5322Date("1 Jan 2024 " + " ".repeat(50000) + "x"); parseRfc5322Date("1" + " 1".repeat(30000)); });
    expect(ms).toBeLessThan(200);
  });
});

describe("parseRfc5322Date", () => {
  it.each([
    ["Mon, 1 Jan 2024 10:00:00 +0000", "2024-01-01T10:00:00+00:00"],
    ["1 Jan 2024 10:00 +0530", "2024-01-01T10:00:00+05:30"],
    ["Tue, 02 Jan 24 08:15:30 EST", "2024-01-02T08:15:30-05:00"],
    ["Sun, 31 Dec 99 23:59:59 GMT", "1999-12-31T23:59:59+00:00"],
    ["Mon, 1 Jan 2024 10:00:00 -0800 (PST)", "2024-01-01T10:00:00-08:00"],
    ["Thu,  4 Jan 2024 10:00:00 +0000", "2024-01-04T10:00:00+00:00"],
  ])("parses %s", (input, iso) => expect(parseRfc5322Date(input)).toBe(iso));
  it.each([
    "31 Feb 2024 10:00:00 +0000", "1 Foo 2024 10:00:00 +0000", "1 Jan 2024 24:00:00 +0000", "1 Jan 2024 10:60:00 +0000",
    "1 Jan 2024 10:00:00", "1 Jan 2024 10:00:00 +2500", "1 Jan 2024 10:00:00 QQQ", "", "not a date", "1 Jan 1800 10:00:00 +0000",
  ])("rejects %j", (input) => expect(parseRfc5322Date(input)).toBeNull());
});

describe("differential check against PostalMime on well-formed input", () => {
  const collapse = (s: string) => s.replace(/\s+/g, " ").trim();
  it("agrees on header count, order, names and (whitespace-collapsed) values", async () => {
    const mine = parse(raw(SAMPLE_HEADERS));
    const theirs = await PostalMime.parse(SAMPLE_HEADERS);
    expect(mine.headers.map((h) => h.normalizedName)).toEqual(theirs.headers.map((h) => h.key));
    expect(mine.headers.map((h) => collapse(h.unfoldedValue))).toEqual(theirs.headers.map((h) => collapse(h.value)));
  });
  it("shows where PostalMime silently loses headers that this parser keeps", async () => {
    const text = "X-Weird : spaced\r\nnot a header\r\nFrom: a@b.example\r\n";
    const theirs = await PostalMime.parse(text);
    // PostalMime treats the first malformed line as the start of the body: every later header
    // (including From) vanishes with no warning, and the key keeps its trailing space.
    expect(theirs.headers.map((h) => h.key)).toEqual(["x-weird "]);
    const mine = parse(raw(text));
    expect(mine.headers.map((h) => h.normalizedName)).toEqual(["x-weird", "from"]);
    expect(mine.issues.length).toBeGreaterThan(0);
  });
});
