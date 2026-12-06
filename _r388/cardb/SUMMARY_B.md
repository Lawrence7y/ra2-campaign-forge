# SUMMARY_B.md

- Verdict: **H1**
- Distinguishing sentence: Bounded detail decode from 0x7cd989 reaches ret at 0x7cd9f4; esi walks 0x87c2a8..0x87c368 by +4; 0x7cd98b loads DeleteCriticalSection from dword ptr [0x7e11e4] into edi, and the loop body (0x7cd9bd) plus the four tail calls (0x7cd9d8/e0/e8/f0) all call edi; the tail pushes exactly 0x87c2cc/0x87c2dc/0x87c2ec/0x87c2ac inside the 48-dword range.
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Positive controls: 6/6 PASS
- Negative controls: 9/9 PASS
- Invariants: 18/18 PASS
- Bounded decode: 34 instructions, terminal ret at 0x7cd9f4=True
- Loop: init=True add=True cmp=True jl=True span=0xc0 (48 dwords)
- IAT 0x7e11e4 -> DeleteCriticalSection (loaded into edi at 0x7cd98b; loop and tail call edi; 4-byte stride verified)
- Tail slots in range: 0x87c2cc, 0x87c2dc, 0x87c2ec, 0x87c2ac
- Raw hits: 27 total, 13 detail-verified, 14 unverified-not-counted
- Actual harness turn count: **9 tool turns at artifact write; final delivery turn 10**.
- Artifacts: `_r388/cardb/result.json`, `_r388/cardb/evidence.txt`, `_r388/cardb/SUMMARY_B.md`.
- No runtime values, lock state or slot contents are claimed; all evidence is raw-file/PE/static-decode only.
