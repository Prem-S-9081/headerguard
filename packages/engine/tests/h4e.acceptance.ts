import { expect, it } from "vitest";
import { AnalysisReportSchema, analyzeEmailInput, LIMITS } from "../src";
import { ERROR_MESSAGES } from "../src/input/types";

const META = { reportId: "hg-0123456789abcdef", generatedAt: "2024-01-01T00:00:00Z" };
const BASE = "From: a@example.com\nDate: Mon, 1 Jan 2024 10:00:00 +0000\nMessage-ID: <x@example.com>\n";
const SEEDS = [
  BASE + "Authentication-Results: mx.example; spf=pass smtp.mailfrom=example.com; dkim=fail\n",
  BASE + "ARC-Seal: i=1; cv=pass\nDKIM-Signature: v=1; d=example.com; s=test; b=abc=\n",
  BASE + "Received: from sender.example ([192.0.2.1]) by mx.example with ESMTPS; Mon, 1 Jan 2024 10:00:00 +0000\n",
  BASE + "X-Forefront-Antispam-Report: CAT:PHSH; SCL:5;\nX-Spam-Status: Yes\n",
  BASE + "Content-Type: text/plain; charset=utf-8\nList-Unsubscribe: <https://example.com/u>\n",
  BASE + "Reply-To: user@xn--e1afmkfd.example\nSubject: =?UTF-8?B?SGVsbG8=?=\n",
];
const TOKENS = ["\0", "\r", "\n", "\t", " ", ";", "=", "(", ")", '"', "\\", "[", "]", "\u2028", "\u202e", "é", "😀", "__proto__", "constructor", "<", ">"];
let state = 0x48473445;
function random(n: number): number {
  state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
  return (state >>> 0) % n;
}
function mutate(seed: string): string {
  let text = seed;
  const count = 1 + random(8);
  for (let i = 0; i < count; i++) {
    const p = random(text.length + 1);
    const token = TOKENS[random(TOKENS.length)]!;
    switch (random(5)) {
      case 0: text = text.slice(0, p) + token + text.slice(p); break;
      case 1: text = text.slice(0, p) + text.slice(p + 1 + random(12)); break;
      case 2: text = text.slice(0, p) + token.repeat(1 + random(32)) + text.slice(p + 1); break;
      case 3: text += "\n" + token + ": " + token; break;
      default: text = text.slice(0, p) + text.slice(p, p + 1 + random(32)) + text.slice(p); break;
    }
  }
  return text;
}
function verify(input: unknown, label: string, requireSuccess = false): boolean {
  const r = analyzeEmailInput(input, META);
  if (!r.ok) {
    if (requireSuccess || r.error.code === "INTERNAL_ERROR" || r.error.code === "ENVIRONMENT_UNSUPPORTED" || r.error.message !== ERROR_MESSAGES[r.error.code]) {
      throw new Error(`${label}: unexpected ${r.error.code}`);
    }
    return false;
  }
  const report = r.value;
  const json = JSON.stringify(report);
  if (Buffer.byteLength(json) > LIMITS.MAX_REPORT_BYTES || !AnalysisReportSchema.safeParse(JSON.parse(json)).success) throw new Error(`${label}: report integrity/budget`);
  if (report.trustBoundary.status !== "unestablished" || report.independentChecksPerformed.length !== 0 || report.exchange.trust.level !== "indeterminate") throw new Error(`${label}: trust boundary`);
  const ref = (e: { headerIndex: number; headerName: string }) => {
    if (report.parsed.headers[e.headerIndex]?.name !== e.headerName || Object.hasOwn(e, "rawValue")) throw new Error(`${label}: evidence mismatch`);
  };
  for (const a of report.authentication) {
    if (a.independentlyVerified || a.trust.level !== "indeterminate") throw new Error(`${label}: authentication trust`);
    a.evidence.forEach(ref);
  }
  for (const h of report.routing) {
    if (h.trust.level !== "indeterminate" || h.rawValue !== report.parsed.headers[h.headerIndex]?.rawValue) throw new Error(`${label}: routing integrity`);
    ref(h.evidence);
  }
  for (const f of report.findings) f.evidence.forEach(ref);
  for (const o of [...(report.vendors?.observations ?? []), ...(report.metadata?.observations ?? [])]) {
    if (o.trust.level !== "indeterminate") throw new Error(`${label}: observation trust`);
    ref(o.evidence);
  }
  return true;
}

for (let batch = 0; batch < 12; batch++) {
  it(`mutation batch ${batch + 1}: 1000 cases`, () => {
    state = (0x48473445 + batch) >>> 0;
    let accepted = 0;
    for (let i = 0; i < 1000; i++) {
      const text = mutate(SEEDS[random(SEEDS.length)]!);
      const input = i % 2 === 0 ? { kind: "raw-headers", text } : { kind: "eml", fileName: "sample.eml", bytes: new TextEncoder().encode(text) };
      if (verify(input, `mutation ${batch}:${i}`)) accepted++;
    }
    expect(accepted).toBeGreaterThan(0);
    console.log(`mutation batch ${batch + 1}: accepted=${accepted}, rejected=${1000 - accepted}`);
  });
}

const HEADERS = ["ARC-Seal", "DKIM-Signature", "ARC-Message-Signature", "Authentication-Results", "ARC-Authentication-Results", "Received-SPF", "Received", "From", "Reply-To", "Content-Type", "Content-Disposition", "X-Forefront-Antispam-Report", "List-Unsubscribe"];
const PATTERNS = [" ", "\t", "(", '"', "\\\"", "[", ";a=", "é"];
for (const name of HEADERS) {
  it(`parser stress matrix: ${name} (512 cases)`, () => {
    let accepted = 0;
    for (const [p, pattern] of PATTERNS.entries()) for (let size = 1; size <= 32; size++) for (const suffix of ["", "z"]) {
      const text = BASE + `${name}: i=1; cv=y${pattern.repeat(size * 8)}${suffix}\n`;
      if (verify({ kind: "raw-headers", text }, `matrix ${name}:${p}:${size}:${suffix}`)) accepted++;
    }
    expect(accepted).toBeGreaterThan(0);
    console.log(`matrix ${name}: accepted=${accepted}, rejected=${512 - accepted}`);
  });
}

const probes = [
  { name: "ARC", make: (n: number) => ("ARC-Seal: i=1; cv=y" + " ".repeat(n) + "z\n").repeat(3) },
  { name: "DKIM", make: (n: number) => "DKIM-Signature: v=1; a=y" + " ".repeat(n) + "z\n" },
  { name: "Received", make: (n: number) => ('Received: "' + '\\"'.repeat(n / 2) + "\n").repeat(4) },
];
for (const probe of probes) {
  it(`scaling: ${probe.name}`, () => {
    const run = (n: number) => {
      const input = { kind: "raw-headers", text: BASE + probe.make(n) };
      const start = performance.now();
      const result = analyzeEmailInput(input, META);
      const elapsed = performance.now() - start;
      expect(result.ok).toBe(true);
      expect(elapsed).toBeLessThan(1500);
      return elapsed;
    };
    run(8000);
    const medians = [8000, 16000, 32000, 64000].map(n => {
      const samples = Array.from({ length: 5 }, () => run(n)).sort((a, b) => a - b);
      console.log(`${probe.name} ${n}: ${samples.map(x => x.toFixed(2)).join(", ")} ms`);
      return samples[2]!;
    });
    for (let i = 1; i < medians.length; i++) expect(medians[i]!).toBeLessThanOrEqual(Math.max(25, medians[i - 1]! * 3.5));
  });
}

it("resource boundaries and body isolation", () => {
  const body = "BODY_ONLY_SENTINEL" + "x".repeat(4 * 1024 * 1024);
  const result = analyzeEmailInput({ kind: "eml", fileName: "sample.eml", bytes: new TextEncoder().encode(BASE + "\n" + body) }, META);
  expect(result.ok).toBe(true);
  expect(JSON.stringify(result)).not.toContain("BODY_ONLY_SENTINEL");
  for (const [input, code] of [
    [{ kind: "raw-headers", text: "x".repeat(LIMITS.MAX_HEADER_TEXT_CHARS + 1) }, "INPUT_TOO_LARGE"],
    [{ kind: "eml", fileName: "sample.eml", bytes: new Uint8Array(LIMITS.MAX_EML_BYTES + 1) }, "INPUT_TOO_LARGE"],
    [{ kind: "eml", fileName: "../sample.eml", bytes: new TextEncoder().encode(BASE) }, "INVALID_FILE_NAME"],
  ] as const) {
    expect(analyzeEmailInput(input, META)).toEqual({ ok: false, error: { code, message: ERROR_MESSAGES[code] } });
  }
  const addresses = Array.from({ length: 200 }, (_, i) => `user${i}@example.com`).join(", ");
  const text = ["From", "To", "Cc", "Reply-To", "Return-Path"].map(name => `${name}: ${addresses}`).join("\n");
  expect(analyzeEmailInput({ kind: "raw-headers", text }, META)).toEqual({ ok: false, error: { code: "REPORT_TOO_LARGE", message: ERROR_MESSAGES.REPORT_TOO_LARGE } });
  expect(verify({ kind: "raw-headers", text: BASE + "Authentication-Results: mx.example; " + "spf=pass; ".repeat(200) + "(" + "x".repeat(59000) + ")" }, "amplification", true)).toBe(true);
});
