# Phase 4D acceptance candidate

Baseline: 416 tests locally confirmed by project owner. Candidate adds DET-027 and DET-028 and five tests (421 expected). Full suite not run in this environment.

| Workstream | Implementation / residual limitation |
|---|---|
| 4D.1 consistency | DET-002/003/011–020/026–028; reported evidence only |
| 4D.2 impersonation | DET-008/024/025; no brand ownership, lookalike or confusable database |
| 4D.3 authentication | DET-001/003/005/007/020/026/027; no independent verification |
| 4D.4 routing | DET-004/016–018; no external infrastructure validation |
| 4D.5 vendor | DET-006/009/025; documented existing mappings only |
| 4D.6 conflicts | DET-010/013/021/022/028; explicit negative phishing mappings unavailable, not inferred from spam or malware |
| 4D.7 manipulation | DET-014/023; selected Unicode controls, not comprehensive obfuscation |
| 4D.8 duplicates/malformed | DET-005/011/019 |
| 4D.9 risk | Existing categorical assessor and correlation; new findings informational |
| 4D.10 regression | Existing adversarial tests plus five new cases; local full suite pending |

DET-027 compares reporter, domain, selector and case-sensitive signature prefix (minimum eight characters); a matching prefix is not proof of identical signatures. DET-028 compares explicit SES virus and AMP malware results; scan scopes may differ. Neither rule upgrades trust. No new dependencies or network calls. This is not a certification of the entire original specification. Remaining gaps require source validation and acceptance decisions.
