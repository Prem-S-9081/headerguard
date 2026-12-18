import PostalMime, { addressParser, decodeWords } from "postal-mime";

const show = (t, v) => console.log("\n== " + t + "\n" + (typeof v === "string" ? v : JSON.stringify(v, null, 1)));
const hdrOnly = [
  "Received: from evil.example (1.2.3.4) by mx1.example.net; Mon, 1 Jan 2024 10:00:00 +0000",
  "Authentication-Results: mx1.example.net; spf=pass smtp.mailfrom=a.example",
  "Received: from legit.example (5.6.7.8) by mx2.example.net; Mon, 1 Jan 2024 09:59:00 +0000",
  "Authentication-Results: fake.example; dkim=pass header.d=bank.example",
  "From: =?UTF-8?B?w4lyaWM=?= <eric@example.com>",
  "Subject: Folded",
  "  subject continues",
  "\tand again",
  "Broken line without colon",
  "X-Weird : spaced name",
  "",
].join("\r\n");

for (const [label, input] of [
  ["a) header-only, CRLF, trailing blank line", hdrOnly],
  ["a2) header-only, no trailing blank line", hdrOnly.replace(/\r\n$/, "")],
  ["b) full eml", hdrOnly + "Content-Type: text/plain\r\n\r\nbody <script>x</script>\r\n"],
]) {
  try {
    const r = await PostalMime.parse(input);
    show(label + " headers[key,value]", r.headers.map((h) => [h.originalKey, h.value]));
    show(label + " headerLines", r.headerLines?.map((h) => h.line));
    show(label + " from", r.from);
  } catch (e) { show(label + " THREW", String(e)); }
}

try {
  const lots = Array.from({ length: 5000 }, (_, i) => `Received: from h${i} by m${i}`).join("\r\n") + "\r\n\r\n";
  const t = performance.now(); const r = await PostalMime.parse(lots);
  show("DoS 5000 Received", { parsed: r.headers.length, ms: Math.round(performance.now() - t) });
} catch (e) { show("DoS THREW", String(e)); }

show("decodeWords", decodeWords("=?UTF-8?B?w4lyaWM=?= x"));
show("addressParser", addressParser('"Evil <script>" <a@b.example>, undisclosed:;'));
show("addressParser garbage", addressParser("<<<>>> ,,, @@"));
