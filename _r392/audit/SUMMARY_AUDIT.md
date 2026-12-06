# S392 R392 Audit Summary

- Harness turns used: 40
- Static audit only; `gamemd.exe` was NOT launched. No runtime facts inferred.
- Controls: 13/13 CONFIRMED.
- Claim A verdicts: 0x7d94c4=CONFIRMED, 0x7d96a8=CONFIRMED, 0x7d9707=CONFIRMED
- Claim A caller counts recomputed: 0x7d94c4=2 (claim 2), 0x7d96a8=4 (claim 4), 0x7d9707=5 (claim 5)
- Claim B verdict: CONFIRMED (claim H2, recomputed H2).
- Claim B: raw dword census 4 hits at ['0x3d5f08', '0x3d5f79', '0x3d94f3', '0x3d9576']; detail bytes7 83 3d a4 c2 87 00 01 at all four; full-scan mentions 4; immediate loads 0.
- R391 shifted-VA exception verified: 0x7e2aac bytes `70 05` -> `jo 0x7e2ab3`; no blanket non-branch claim made.
- 64KB chunk boundaries aligned: 17/61 (global count caveat only; all target callers and mentions reside in chunk 61 whose 0x7d1000 start boundary IS aligned, so caller/mention counts are unaffected).
- Findings: 0
- none