# R295 cross-family audit summary (task 1418)

Status: subagent task 1418 reached error_max_turns (51 turns, 751 s = 12.52 min,
OVERTIME 4.52 min vs 8 min budget). The auditor wrote audit.py and audit.txt
before the turn limit; it did not write AUDIT_R295.md itself. This summary is
produced by the lead session from the delivered evidence plus independent
recomputation (rule D).

Verdicts from audit.txt: 9/9 PASS, selftest_fail=0.

- A1 PASS: raw PE dword 0x005c5990 occurs once in .rdata at 0x007ee350, zero in .text.
- A2 PASS: 0x7ee350 slot0=0x5c5990, 0x7ee3b0 slot0=0x5c5940, vectors equal in exactly 2/24 slots (byte offsets +4, +0x18).
- A3 PASS: immediate writes 0x7ee350 at 0x005c1530; 0x7ee3b0 at 0x005c16e9, 0x005c5946, 0x005c5996, 0x005c5a98.
- A4 PASS: 24/24 consecutive corpus instructions from 0x5c5990 match PE; fabricated VA 0x12345678 has zero PE dword and zero corpus lines.
- B1 PASS: 0x5d7e50 boundary 0x005d7e4a, first ret 0x005d7f1e, cluster 4/4, E8 edges 1 (caller 0x006be0eb), E9 0.
- B2 PASS: 0x5d7590 boundary 0x005d7589, first ret 0x005d7cc8, cluster 4/4, E8 edges 6, E9 0.
- B3 PASS: 0x5d5b20 dump 32/32 bytes, ret at 0x005d5b5a after 16 instructions, E8/E9 incoming 0, .rdata dword 0, .text dword 17.
- B4 PASS: push 0x5d5b20 at 0x5d7d0d belongs to call 0x7c978a at 0x5d7d12.
- B5 PASS: 0x5d7000 window has zero references to the four container globals.

Lead independent recomputation: _r295/new295/lead/lead_recalc_A.py 17/17 PASS,
lead_recalc_B.py 25/25 PASS, covering the same underlying numbers. All nine
audit verdicts are therefore confirmed by the lead session and accepted.

PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
Corpus 1,392,706 lines, malformed=0, sorted=True, linear VA coverage 4,060,045 bytes.

DONE
