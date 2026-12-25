import { describe, expect, it } from "vitest";

import {
  analyzeIdentity,
  parseEmailInput,
} from "../src";

import { raw, crlf } from "./helpers";

function run(...headers: string[]) {
  const result = parseEmailInput(
    raw(crlf(headers)),
  );

  if (!result.ok) {
    throw new Error(result.error.code);
  }

  return analyzeIdentity(result.value);
}

describe("Identity analyzer", () => {
  it("accepts matching domains", () => {
    const result = run(
      "From: sender@example.com",
      "Reply-To: support@example.com",
      "Return-Path: <bounce@example.com>",
    );

    expect(result.signals).toEqual([]);
  });

  it("detects different Reply-To domains", () => {
    const result = run(
      "From: sender@example.com",
      "Reply-To: sender@other.example",
    );

    expect(result.signals).toHaveLength(1);

    expect(result.signals[0]?.kind)
      .toBe("reply-to-domain-mismatch");

    expect(result.signals[0]?.evidence)
      .toHaveLength(2);
  });

  it("detects different Return-Path domains", () => {
    const result = run(
      "From: sender@example.com",
      "Return-Path: <bounce@mailer.example>",
    );

    expect(result.signals[0]?.kind)
      .toBe("return-path-domain-mismatch");
  });

  it("detects conflicting From headers", () => {
    const result = run(
      "From: sender@example.com",
      "From: other@other.example",
    );

    expect(
      result.signals.some(
        (signal) =>
          signal.kind === "conflicting-from",
      ),
    ).toBe(true);
  });

  it("does not guess missing identities", () => {
    const result = run(
      "Subject: No sender identity",
    );

    expect(result.signals).toEqual([]);
    expect(result.limitations.join(" "))
      .toMatch(/could not be established/);
  });

  it("does not treat a human display name as spoofing", () => {
    const result = run(
      "From: Example Support <sender@example.com>",
    );

    expect(result.signals).toEqual([]);
  });

  it("detects explicit mailbox-like display mismatch", () => {
    const result = run(
      'From: "support@bank.example" <sender@other.example>',
    );

    expect(
      result.signals.some(
        (signal) =>
          signal.kind === "display-name-mismatch",
      ),
    ).toBe(true);
  });

  it("compares retained Reply-To headers without establishing a unique reply identity", () => {
    const result = run(
      "From: sender@example.com",
      "Reply-To: sender@other.example",
      "Reply-To: sender@third.example",
    );

    expect(result.signals.map(s => s.kind)).toContain("reply-to-domain-mismatch");
  });
});
describe("Phase 4R-C identity regression", () => {
  it("compares all Reply-To mailboxes in a single field", () => {
    const result = run("From: a@bank.com", "Reply-To: a@bank.com, b@other.example");
    expect(result.signals.find(s => s.kind === "reply-to-domain-mismatch")?.evidence).toHaveLength(2);
  });
  it("accepts multiple matching reply domains", () => {
    expect(run("From: a@bank.com", "Reply-To: a@bank.com, b@bank.com").signals).toEqual([]);
  });
  it("reports multiple authors without claiming a conflict", () => {
    expect(run("From: a@bank.com, b@bank.com", "Sender: a@bank.com").signals.map(s => s.kind)).toEqual(["multiple-from-mailboxes"]);
  });
  it("compares Unicode and ASCII IDNA equivalents", () => {
    expect(run("From: a@bücher.example", "Reply-To: b@xn--bcher-kva.example").signals).toEqual([]);
  });
  it("compares distinct internationalized domains", () => {
    expect(run("From: a@bücher.example", "Reply-To: b@other.example").signals.map(s => s.kind)).toContain("reply-to-domain-mismatch");
  });
  it("discloses unsupported reply domains", () => {
    expect(run("From: a@bank.com", "Reply-To: b@bad_domain.example").limitations.join(" ")).toMatch(/could not be compared/);
  });
  it("detects a bracketed mailbox inside a display name", () => {
    expect(run('From: "CEO <a@bank.com>" <b@other.example>').signals.map(s => s.kind)).toContain("display-name-mismatch");
  });
  it("does not flag matching embedded mailbox", () => {
    expect(run('From: "CEO <a@bank.com>" <a@bank.com>').signals).toEqual([]);
  });
});
