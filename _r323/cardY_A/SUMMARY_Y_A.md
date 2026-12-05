# R323Y Card A Summary - strict bodies of the two constructors

## Verdict

H1. The two strict bodies differ in both observed dimensions:

- Immediate values written to memory differ. Body 0x477db0 writes the vtable-like immediates 0x7e4db8 and 0x7e4e78, plus data immediates 0x0, 0x1, 0xa. Body 0x477be0 writes only 0x7e4db8 and 0x1.
- Destination displacement forms differ. Body 0x477db0 has 7 distinct (base, displacement, width) forms, including dword writes at [esi+0x10] and [esi+0x14]. Body 0x477be0 has 5 distinct forms and lacks both of those displacements.
- Both bodies share the same destination base register, esi, so the ESI parent object is shared but the field-write families are not the same.

No runtime execution-order claim, no object identity claim, no dynamic inference is made. The verdict follows only from the emitted static rows.

## Boundaries and row counts

- Body 0x477db0: preceding ret at 0x477da8 (c20400, ret 4), first ret at or after entry at 0x477e0a (c20800, ret 8), strict body rows 32, memory writes 11, call rows 1.
- Body 0x477be0: preceding ret at 0x477bd9 (c20400, ret 4), first ret at or after entry at 0x477c0e (c20800, ret 8), strict body rows 22, memory writes 6, call rows 0.
- No boundary is missing or duplicated, so H3 is not selected.
- Corpus rows 1392706; result.txt lines 234, bytes 10870.

## Memory-write sets

- 0x477db0 immediate set: 0x0 (3 writes), 0x1 (2), 0xa (1), 0x7e4db8 (1), 0x7e4e78 (1), no-immediate (3). Base set: esi (11 writes). Displacement forms: [esi] dword, [esi+4] dword, [esi+8] dword, [esi+0xc] byte, [esi+0xd] byte, [esi+0x10] dword, [esi+0x14] dword.
- 0x477be0 immediate set: 0x1 (1), 0x7e4db8 (1), no-immediate (4). Base set: esi (6 writes). Displacement forms: [esi] dword, [esi+4] dword, [esi+8] dword, [esi+0xc] byte, [esi+0xd] byte.

## PE anchors

PE image base 0x400000. Bytes below are 64-byte reads at file offset (VA minus image base plus section delta).

- Entry 0x477db0, file offset 0x00077db0: 8b 44 24 04 56 8b f1 85 c0 c7 46 04 00 00 00 00 89 46 08 c6 46 0c 01 c6 46 0d 00 c7 06 b8 4d 7e 00 74 20 8b 4c 24 0c 85 c9 74 05 89 4e 04 eb 13 c1 e0 02 50 e8 2e 10 35 00 83 c4 04 89 46 04 c6. DWORD0_LE 0x0424448b.
- Entry 0x477be0, file offset 0x00077be0: 8b 44 24 04 56 8b f1 33 d2 3b c2 89 56 04 89 46 08 c6 46 0c 01 88 56 0d c7 06 b8 4d 7e 00 74 24 8b 4c 24 0c 3b ca 74 09 89 4e 04 8b c6 5e c2 08 00 c1 e0 02 50 e8 fd 11 35 00 83 c4 04 89 46 04. DWORD0_LE 0x0424448b.
- Write row 0x477dcb (imm 0x7e4db8), file offset 0x00077dcb: c7 06 b8 4d 7e 00 74 20 8b 4c 24 0c 85 c9 74 05 89 4e 04 eb 13 c1 e0 02 50 e8 2e 10 35 00 83 c4 04 89 46 04 c6 46 0d 01 c7 06 78 4e 7e 00 c7 46 14 0a 00 00 00 c7 46 10 00 00 00 00 8b c6 5e c2. DWORD0_LE 0x4db806c7.
- Vtable VA 0x7e4db8, file offset 0x003e4db8: 30 86 47 00 30 7c 47 00 70 7c 47 00 20 7d 47 00 50 7d 47 00 90 7d 47 00 90 78 47 00 30 ce 7f 00 90 79 47 00 30 7c 47 00 10 7e 47 00 40 78 47 00 10 7f 47 00 70 78 47 00 90 78 47 00 60 ce 7f 00. DWORD0_LE 0x00478630.
- Write row 0x477df3 (imm 0x7e4e78), file offset 0x00077df3: c7 06 78 4e 7e 00 c7 46 14 0a 00 00 00 c7 46 10 00 00 00 00 8b c6 5e c2 08 00 90 90 90 53 55 8b 6c 24 0c 56 85 ed 57 8b f1 74 7c 8b 5c 24 18 c6 46 0c 00 85 db 75 14 8d 04 ad 00 00 00 00 50 e8. DWORD0_LE 0x4e7806c7.
- Vtable VA 0x7e4e78, file offset 0x003e4e78: 10 7b 47 00 30 7c 47 00 10 7e 47 00 40 78 47 00 10 7f 47 00 70 78 47 00 90 78 47 00 00 00 00 00 00 00 00 00 00 00 4e 40 39 9d 52 a2 46 df 91 3f 00 00 00 00 00 00 4e 40 39 9d 52 a2 46 df 91 3f. DWORD0_LE 0x00477b10.
- Write row 0x477bf8 (imm 0x7e4db8), file offset 0x00077bf8: c7 06 b8 4d 7e 00 74 24 8b 4c 24 0c 3b ca 74 09 89 4e 04 8b c6 5e c2 08 00 c1 e0 02 50 e8 fd 11 35 00 83 c4 04 89 46 04 c6 46 0d 01 8b c6 5e c2 08 00 90 90 90 90 90 90 53 56 8b 71 08 57 8b 7c. DWORD0_LE 0x4db806c7.
- Vtable VA 0x7e4db8, file offset 0x003e4db8, is the same anchor as above and its 64 bytes are identical.

## Controls

- Positive control for 0x477db0: PASS. Body contains call row 0x477de4 e82e103500 call 0x7c8e17 and 11 memory writes. Supplemental check: zero calls whose operand target equals 0x477db0.
- Secondary observation for 0x477be0: 0 call rows and 6 memory writes. The card-stipulated positive control requiring the call-to-entry row applies to 0x477db0 only, so this is reported as a secondary observation rather than a failure of the stipulated control.
- Negative control fake entries 0x477db1 and 0x477be1: PASS, no exact entry row for either.
- Negative control fake immediate 0x7effff: PASS, zero memory writes with that immediate.

## Hashes and hygiene

- TSV SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706.
- PE SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Output files are LF only: CR count 0 and backtick count 0 in result.txt.

## Turn accounting

Requested budget 80 turns. Actual main-session turns used before first complete result.txt: exploratory hashes/format 1, corrected-window exploration 1, first evidence.py run 1, result inspection 1, first patch attempt 1, truncated here-doc diagnosis and full rewrite attempt 1, Write-based reliable rewrite 1, corrected run and inspection 1, width and control semantics patch and rerun 1, explicit hygiene counters and rerun 1. Total 11 turns including this summary preparation, well within budget. No subagents were dispatched and no gamemd.exe execution occurred.
