const enc = new TextEncoder();
export const bytes = (s: string): Uint8Array => enc.encode(s);
export const eml = (b: Uint8Array | string, fileName: string | null = "message.eml") => ({
  kind: "eml" as const, fileName, bytes: typeof b === "string" ? bytes(b) : b,
});
export const raw = (text: string) => ({ kind: "raw-headers" as const, text });
export const crlf = (lines: string[]): string => lines.join("\r\n") + "\r\n";

export const SAMPLE_HEADERS = crlf([
  "Received: from evil.example (evil.example [203.0.113.9]) by mx1.example.net with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000",
  "Authentication-Results: mx1.example.net; spf=pass smtp.mailfrom=a.example; dkim=pass header.d=a.example",
  "Received: from legit.example (legit.example [198.51.100.7]) by mx2.example.net; Mon, 1 Jan 2024 09:59:00 +0000",
  "Authentication-Results: fake.example; dkim=pass header.d=bank.example",
  "Return-Path: <bounce@a.example>",
  "From: =?UTF-8?B?w4lyaWM=?= <eric@A.Example>",
  "To: \"Doe, Jane\" <jane@corp.example>, bob@corp.example",
  "Cc: undisclosed-recipients:;",
  "Reply-To: <help@other.example>",
  "Subject: Quarterly",
  "  report",
  "Date: Mon, 1 Jan 2024 09:58:00 +0000 (UTC)",
  "Message-ID: <abc123@a.example>",
  "X-Forefront-Antispam-Report: CIP:203.0.113.9;CTRY:US;SFV:NSPM;SCL:1",
  "X-Microsoft-Antispam: BCL:0;",
  "X-MS-Exchange-Organization-SCL: 1",
  "X-MS-Exchange-Organization-AuthAs: Anonymous",
  "ARC-Seal: i=1; a=rsa-sha256; d=google.com; s=arc-20160816; cv=none",
  "ARC-Message-Signature: i=1; a=rsa-sha256; d=google.com",
  "ARC-Authentication-Results: i=1; mx.google.com; spf=pass",
  "Received-SPF: pass (mx1.example.net: domain of a.example designates 203.0.113.9 as permitted sender)",
  "DKIM-Signature: v=1; a=rsa-sha256; d=a.example; s=sel1; h=from:to; bh=abc=; b=def=",
]);
