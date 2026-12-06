# S397 R397 Audit - Independent recheck of R397 card A and card B

You are a static reverse-engineering auditor on t628. Requested budget: 65 turns. Complete in one bounded Python pass and return as soon as all listed claims are recomputed. Do not launch gamemd.exe. Do not disassemble whole .text with detail=True. Do not edit baselines, gates, FACT_INDEX or any card artifacts; write only under _r397/audit.

Audit target artifacts: _r397/carda/result.json, _r397/cardb/result.json, out/reverse/symbols.json, ra2bench/gamemd.exe.

Claims to recheck:
A1 file hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and PE mapping ImageBase 0x400000, .text VA 0x401000 raw 0x1000 rsize 0x3e0000, .data VA 0x812000 raw 0x412000 rsize 0x6c000.
A2 exact bytes at 0x7d06e8 a1c882b70085c0740fff742404ffd0 and setter 0x7d06be 566a09e82fd3ffff8b44240c8b35c882b7006a09a3c882b700e87ad3ffff598bc6595ec3.
A3 three E8 call instructions at 0x7c9461 e882720000, 0x7d1063 e880f6ffff, 0x7d33df e804d3ffff all resolve to 0x7d06e8.
A4 card A per-site push bytes and last esi write: at 0x7c945d ff742404 and no [esp+4] producer in 512 bytes; at 0x7d1062/0x7d33de 56 and last esi write 0x7d1040/0x7d3391 both and esi,0xfffffff0.
A5 guard claim: 0x7d1063 and 0x7d33df have literal cmp [0xb782c4],0 but 0x7c9461 does not; raw c4 82 b7 00 appears at 0x7c9432 push and two cmp sites.
A6 card B raw hits: c4 82 b7 00 exactly 3 and c8 82 b7 00 exactly 4 in .text; c4 writes 0 and c8 writes 1 at 0x7d06d2.
A7 symbol tokens 7d06e8, 7c9461, 7d1063, 7d33df, b782c4, b782c8, ZZZ_NO_SUCH_397_A and ZZZ_NO_SUCH_397_B all have zero hits in out/reverse/symbols.json.
A8 card B detail=True count 7 and card A detail=True byte count 228; no reported number in either result.json claims a runtime value.

Method: write one Python script in _r397/audit/recompute.py that loads both result.json files, recomputes A1 through A8 directly from the raw binary and symbols.json, emits _r397/audit/audit_recompute.json and _r397/audit/AUDIT_SUMMARY.md with per-claim CONFIRMED, REFUTED or QUALIFIED and exact measured values. Use capstone skipdata=True on narrow windows only and detail=True only on individual instructions. Include positive and negative controls and actual harness turn count. Report honest MISMATCH if any supplied claim conflicts with raw bytes. Write only under _r397/audit. Do not edit any card artifacts.
