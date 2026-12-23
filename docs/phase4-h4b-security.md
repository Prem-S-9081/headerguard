# H4B — HG-007 report resource safety candidate

- Breaking report contract version 2.0: evidence references contain headerIndex, headerName and note; resolve raw text from parsed.headers. Version 1.0 is not accepted by the new schema. No migration of persisted reports is provided.
- Canonical references validate index/name, not a duplicated raw-value assertion. This is not cryptographic integrity or full recomputation of findings. Routing raw-value consistency is still checked against the canonical header. Other structured fields and risk validation are retained.
- Proposed compact JSON UTF-8 budget: 2 MiB. Oversized analysis fails with REPORT_TOO_LARGE and no partial report. Count before report schema cloning and again in schema validation; also check parsed output before running analyzers. The counter serializes individual scalars, not the whole report. It is for plain JSON data, not arbitrary JS objects.
- Remaining duplication in parsed addresses, routing and Exchange is bounded by rejection, not removed. This is not a peak heap bound; parsing and analyzer construction still occur before some checks. Future worker and export limits remain required.
- Four new tests: byte accounting, repeated authentication evidence, aggregate pipeline rejection and schema rejection. Existing evidence tests migrated to canonical references. Full runtime and typecheck pending owner verification.
- No dependency, trust or risk policy changes. Preserve H4A checkpoint. Do not push until acceptance.
