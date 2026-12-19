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

  it("does not compare ambiguous Reply-To headers", () => {
    const result = run(
      "From: sender@example.com",
      "Reply-To: sender@other.example",
      "Reply-To: sender@third.example",
    );

    expect(result.signals).toEqual([]);
  });
});