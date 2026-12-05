# R347 evidence: helper roles from 0x7c947e and 0x7c948d, and the ja branch at 0x7c947a

## Question and distinguishing observation

Q1 asks whether the two direct call targets reached from the 0x7c946e..0x7c94bb caller body, 0x7cd9f5 at 0x7c947e and 0x7cda56 at 0x7c948d, are independent ret-bounded helpers and what imported APIs and tracked-global references distinguish their roles. The distinguishing observation is each target's strict ret bounds, its IAT slot resolution through the PE import table, and zero or nonzero references to 0xb78b88, 0xb78b90 and 0xb78b98. Q2 asks whether the static byte at 0x87c584 plus the decoded compare and ja uniquely selects a path; the distinguishing observation is whether the compare's other operand is a runtime register or a static value.

## Inputs and hashes

TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV rows: 1392706, parse failures 0.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Image base: 0x400000.

## Q1: helper bodies and imported API roles

Verdict H2, qualified. Both targets are independent ret-bounded helpers with different imported API profiles. Neither is an allocator wrapper by imported call, neither references the tracked globals, and neither writes a vtable-like immediate. They are critical-section state helpers, not object constructors or format helpers.

Caller anchor rows in the 30-row body 0x7c946e..0x7c94bb:
0x7c947e e872450000 call 0x7cd9f5
0x7c9484 e88a660000 call 0x7cfb13
0x7c948d e8c4450000 call 0x7cda56

Helper A 0x7cd9f5..0x7cda55, 37 rows, preceding ret 0x7cd9f4, final ret 0x7cda55. Two IAT calls resolve through the PE import table:
0x7cda32 ff15f4117e00 -> slot 0x7e11f4 KERNEL32.dll InitializeCriticalSection hint 426.
0x7cda4d ff15e8117e00 -> slot 0x7e11e8 KERNEL32.dll EnterCriticalSection hint 102.
The body indexes the 0x87c2a8 table by argument, has a push 0x18 allocation-size path through local call 0x7c9430, and enters the critical section. Tracked globals 0xb78b88, 0xb78b90, 0xb78b98: zero references. Vtable-like immediate hits and writes: zero. Decoded E8 entry edges in the corpus: 55, including the queried caller 0x7c947e.

Helper B 0x7cda56..0x7cda6a, 7 rows, preceding ret 0x7cda55, final ret 0x7cda6a. One IAT call:
0x7cda63 ff15ec117e00 -> slot 0x7e11ec KERNEL32.dll LeaveCriticalSection hint 449.
The body loads the same per-index critical-section pointer from 0x87c2a8 and releases it. Tracked globals: zero references. Vtable-like immediate hits and writes: zero. Decoded E8 entry edges in the corpus: 71, including the queried caller 0x7c948d.

Negative controls: fake targets one byte past each real entry have zero decoded E8 matches. PE and TSV bytes agree at all eight real anchors. Agent-reported self-recursive edge 0x7cda26 inside helper A and internal edge 0x7cda44 inside helper B are not treated as new entry points for the caller body.

## Q2: the ja branch at 0x7c947a

Verdict H3. Static evidence cannot select a unique path.

Exact instruction sequence in the caller body:
0x7c946e 56 push esi
0x7c946f 8b742408 mov esi, dword ptr [esp + 8]
0x7c9473 3b3584c58700 cmp esi, dword ptr [0x87c584]
0x7c9479 57 push edi
0x7c947a 7721 ja 0x7c949d
0x7c947c 6a09 push 9
0x7c947e e872450000 call 0x7cd9f5

The static dword at 0x87c584 is raw f8030000, little-endian value 0x000003f8, in the .data section at file offset 0x47c584. However, the compare's left operand is esi, loaded at 0x7c946f from the runtime stack argument at [esp+8]. The instruction immediately before ja is push edi, which does not set flags. Therefore CF and ZF after cmp depend on the runtime value of esi and cannot be fixed from the static byte. H1 and H2 are both rejected.

Path enumeration:
Fallthrough 0x7c947c..0x7c949c contains three direct E8 calls, including 0x7c9484 call 0x7cfb13, and no IAT call.
Branch 0x7c949d..0x7c94bb contains no direct E8 calls and one IAT call, 0x7c94b3 ff1578127e00 -> slot 0x7e1278 KERNEL32.dll HeapAlloc hint 409.
The branch target decodes to 0x7c949d and the fallthrough starts at 0x7c947c. Both paths end at 0x7c94bb ret.

Controls: PE and TSV bytes agree at all real anchors; fake addresses one byte past each anchor have zero exact matches; the ja row and each call anchor are unique.

## Lead recomputation

Script: /home/t628/projects/ra2-campaign-forge/_r347/lead/lead_recompute.py
Output: /home/t628/projects/ra2-campaign-forge/_r347/lead/lead_recompute.txt
Result: 51 positive assertions, 0 failures, ALL_LEAD_ASSERTIONS_PASS=True.
The lead script independently streams the TSV once, parses the PE import table with pefile, verifies hashes, row counts, both helper bodies, IAT slot names, tracked-global zero counts, entry-edge counts, the static dword, PE/TSV byte equality and negative controls.

## Dispatch and audit record

Free HY4 executor 2133 requested 80 turns, used 21 turns, succeeded in 3.88 minutes, no OVERTIME. Delivered _r347/cardA/evidence.py, result.txt and SUMMARY_A.md with verdict H2 qualified.
Free HY4 executor 2134 requested 80 turns, used 28 turns, succeeded in 3.58 minutes, no OVERTIME. Delivered _r347/cardB/evidence.py, result.txt and SUMMARY_B.md with verdict H3.
No separate auditor was dispatched this round; all executor conclusions were independently recomputed by the lead script under Rule D and matched.

## Hygiene

No gamemd.exe launch. No whole-text detail disassembly. No dynamic inference. No gate or FACT_INDEX modification. No orphan forensic process. Board was 158 lines, below the 260-line archive threshold. CR invariants checked: R14_COMMON 1081, LEAD_LOCK 137, LEDGER 337, STATUS_BOARD 0, BOARD_ARCHIVE 2952.
