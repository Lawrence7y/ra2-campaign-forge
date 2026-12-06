# S389 R389 Card A - SUMMARY (executor hy4)

- **Verdict: H2.** All four entry VAs have zero little-endian dword occurrences anywhere in the raw image, so no aligned call/jmp can be attributed; the +0x10000 negative controls and the 0x87c2a4 (4 hits) positive census confirm the scan itself is live.
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, match=True); file size 4825360 bytes.
- Image base 0x400000; section table proof all PASS (see result.json `pe.section_proof`).
- Positive-control bytes16: all 7 PASS (`0x7d94c4`, `0x7d9601`, `0x7d96a8`, `0x7d9707`, `0x7d94f1`, `0x7d94d7`, `0x7d951d`).
- Raw dword census: `0x87c2a4` = 4 hits (detail-verified); each of the four entries = 0 hits; `+0x10000` controls = 0 branch hits; `0xdeadbeef` unmapped.
- symbols.json exact-address records for the four entries: {"0x7d94c4": {"exact_address_present": false, "status": "ABSENT"}, "0x7d9601": {"exact_address_present": false, "status": "ABSENT"}, "0x7d96a8": {"exact_address_present": false, "status": "ABSENT"}, "0x7d9707": {"exact_address_present": false, "status": "ABSENT"}}; fabricated name `__R389_FABRICATED_NEVER_EXISTS__` hits = 0.
- BSS-only value rejected: PASS. No runtime values, call frequency or register state claimed.
- Invariants: ALL PASS.
- Bounded decode windows for BRANCH hits: 0 (no BRANCH hits, so none required).
- **Actual harness turns: 7** (7 tool-call rounds: reconnaissance, script authoring, one script execution, three edits, artifact turn-count update).
- Artifacts: `_r389/carda/result.json`, `_r389/carda/evidence.txt`, `_r389/carda/SUMMARY_A.md`. No baselines/gates/FACT_INDEX touched.
