# PostalMime validation spike (Phase 2)

Version tested: postal-mime 4.2.1 (MIT-0). Script: `packages/engine/spike/postal-mime-spike.mjs`.

| Question | Result |
|---|---|
| Header-only text (no body)? | Works. Same output with or without a trailing blank line. |
| Full .eml? | Works, but it parses the entire MIME body/attachments, which V1 never uses. |
| Duplicate headers and order? | Preserved, top to bottom. |
| Folded headers? | Unfolded correctly. `headerLines` rewrites CRLF as LF, so original bytes are lost. |
| Malformed lines? | The first malformed line is treated as the start of the body. All later headers (including From) are dropped with no warning. `X-Weird : v` is kept under the key `"x-weird "` (not normalized). |
| Resource limits? | None on header count (5000 parsed). |
| `addressParser` / `decodeWords` helpers? | Good: RFC 2047 decoding works, display names stay literal text, 60K-char hostile inputs finish in < 50 ms. |

Decision: own RFC 5322 header tokenizer for raw evidence (both input kinds). PostalMime is used only for
`addressParser` and `decodeWords`. `PostalMime.parse()` is not called in production code; it appears in tests as a differential oracle.
