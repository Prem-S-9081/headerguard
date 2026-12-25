# K6C-1 — Consolidated reassessment evidence

Candidate: 6948159ed1ec363a4a71b3b9ab1c6a27f48bdd5c. SHA256: 183691BB87F91B17FE62DB6FF4358AB94AFFC0D62DD66234CB4EC081BA1D7AF9. Archive hash recalculated during K6C-1.

Decision: REJECT FOR RELEASE pending residual-risk and scanner disposition. Assistant-led review is not independent third-party assurance.

Preserved differential results: 4224 identical outcomes, 3717 expected outcomes per implementation, 507 shared failures including 286 errors. This is not full conformance. Preserved extra-test logs show four inherited mailto collisions and 16 missing-reference errors, with no successful substitution in that scope. Prior reported five-distribution, rebuild and negative-control results are historical evidence, not newly executed tests. Windows/Linux success is owner-reported.

F-01–05: targeted remediation reported effective. F-06: source maps retain JS rather than TS mapping. F-07: bounded performance improvement, not complexity proof. F-08: prior negative controls passed. F-09: scanner recognition unresolved.

HG-SCA-001 acceptance unchanged. HG-SCA-002–005 remain open. Proposed HG-SCA-006 tracks inherited collisions; Low severity provisional. No new acceptance or suppression.

Next: assess actual call sites and production exposure, classify residual risks, obtain live scanner disposition. Do not integrate or merge until gates are satisfied.

## K6C-2 through K6C-5 update

Owner confirmed candidate commit, successful engine build, empty production dependency listings for AJV and URI.js and no engine dist signature matches. Browser artifact unavailable; browser verification remains mandatory before browser release. HG-SCA-006 temporary acceptance approved 2026-12-25 through 2027-01-24 for current engine scope, weekly review. HG-SCA-002–004 exact advisory/path exceptions conditionally authorized for at most 30 days from activation; no exception active. Fresh Snyk scan required before activation. Owner confirmed nine transferred Git blobs match candidate. Controlled integration for scanning is authorized; merge remains blocked.

Patch SHA256: URI.js 38377fb334c04d6e920bb4fcbf2be577dca581fde020a6e7c5cccb3658dc67ac; AJV 91bcceda8d34222b02ff3b9a463e568ed0d5b30a0d215025be0a8a6278fbcbe4. Reassess on patch/dependency changes, production exposure or compatible upstream fix. Preserve all CI security gates.
