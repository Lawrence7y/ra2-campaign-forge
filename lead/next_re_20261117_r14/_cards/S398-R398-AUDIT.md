# S398 R398 Audit - Independent recheck of R398 card A and card B

You are a short read-only cross-family auditor on t628. Requested budget: 65 turns. Complete in one bounded Python pass and return as soon as all listed mechanical claims are recomputed. Do not launch gamemd.exe. Do not disassemble whole .text with detail=True. Do not edit baselines, gates, FACT_INDEX or any card artifacts; write only under _r398/audit.

Audit target artifacts: _r398/carda/result.json, _r398/cardb/result.json, out/reverse/symbols.json, ra2bench/gamemd.exe.

Claims to recheck mechanically:
A1 file hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and PE mapping ImageBase 0x400000, .text VA 0x401000 raw 0x1000 rsize 0x3e0000, .data VA 0x812000 raw 0x412000 rsize 0x6c000.
A2 exact bytes at 0x7c9430 ff35c482b700, 0x7c945d ff742404, 0x7c9461 e882720000, 0x7d1040 83e6f0, 0x7d3391 83e6f0, 0x7d1062 56, 0x7d1063 e880f6ffff, 0x7d33de 56, 0x7d33df e804d3ffff, 0x7d06e8 a1c882b70085c0740fff742404ffd0.
A3 the three E8 displacements at 0x7c9461, 0x7d1063, 0x7d33df resolve to 0x7d06e8.
A4 raw e882720000 occurs exactly once in .text at 0x7c9461; raw 83e6f0 count is whatever you measure, and both 0x7d1040 and 0x7d3391 are among its addresses.
A5 symbols.json has zero hits for 7c9430, 7c945d, 7c9461, 7d1040, 7d3391, 7d06e8, b782c4, ZZZ_NO_SUCH_398_A, ZZZ_NO_SUCH_398_B.
A6 every VA reported in both result.json files is inside a mapped section and round-trips VA to file offset to VA.
A7 neither result.json contains a claimed runtime value from gamemd.exe; no execution was performed.

Method: write one Python script in _r398/audit/recompute.py that loads both result.json files, recomputes A1 through A7 directly from the raw binary and symbols.json, emits _r398/audit/audit_recompute.json and _r398/audit/AUDIT_SUMMARY.md with per-claim CONFIRMED, REFUTED or QUALIFIED and exact measured values. Use capstone skipdata=True on narrow windows only and detail=True only on individual instructions. Include positive and negative controls and actual harness turn count. Report honest MISMATCH if any supplied claim conflicts with raw bytes. Write only under _r398/audit. Do not edit any card artifacts.
