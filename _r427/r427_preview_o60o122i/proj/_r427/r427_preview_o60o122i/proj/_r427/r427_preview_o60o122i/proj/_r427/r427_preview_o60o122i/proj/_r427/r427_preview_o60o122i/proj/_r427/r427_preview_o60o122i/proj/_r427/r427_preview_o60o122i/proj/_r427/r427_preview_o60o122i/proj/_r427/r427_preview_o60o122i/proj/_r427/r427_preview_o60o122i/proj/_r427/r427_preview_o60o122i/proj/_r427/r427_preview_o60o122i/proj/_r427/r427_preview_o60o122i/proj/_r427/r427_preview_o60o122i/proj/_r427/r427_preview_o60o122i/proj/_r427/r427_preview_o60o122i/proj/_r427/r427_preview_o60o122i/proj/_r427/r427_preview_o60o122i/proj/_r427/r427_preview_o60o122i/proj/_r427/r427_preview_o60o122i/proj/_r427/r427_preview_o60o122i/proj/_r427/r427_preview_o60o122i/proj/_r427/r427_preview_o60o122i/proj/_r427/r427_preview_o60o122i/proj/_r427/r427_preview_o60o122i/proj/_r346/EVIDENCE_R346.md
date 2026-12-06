# R346 evidence: 0x7c9484 caller body and three writer-body API roles

## Inputs and hashes

TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV rows: 1392706, parse failures 0.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Image base: 0x400000.

## Q1: caller body at 0x7c9484

Verdict: H1 under the card rule, with the basis stated narrowly. The body does not write any tracked global and has no vtable immediate; H1 is supported only by the presence of one allocator import call after the branch that skips the 0x7cfb13 path. It is not a claim that 0x7c9484 builds an object state or that the HeapAlloc path executes together with the 0x7cfb13 call.

Strict ret-bounded body: 0x7c946e through 0x7c94bb, 30 instruction rows, 78-byte span. Preceding ret: 0x7c946d. Entry 0x7c946e has one decoded E8 in-edge: 0x7c944d e81c000000 call 0x7c946e.

Key anchors:
0x7c9484 e88a660000 call 0x7cfb13, disp32 0x668a.
0x7c947e e872450000 call 0x7cd9f5.
0x7c948d e8c4450000 call 0x7cda56.
0x7c94b3 ff1578127e00 call dword ptr [0x7e1278].
0x7e1278 import: KERNEL32.dll HeapAlloc, hint 409.
0x7c94bb c3 ret.

Tracked globals inside the body:
0xb78b88 0 references, 0 reads, 0 writes.
0xb78b90 0 references, 0 reads, 0 writes.
0xb78b98 0 references, 0 reads, 0 writes.
Known vtable immediate hits 0, known vtable immediate writes 0.

Other decoded callers into 0x7cfb13: 0x7d0fb6 e858ebffff and 0x7d33ab e863c7ffff. The three caller set is 0x7c9484, 0x7d0fb6, 0x7d33ab.

Negative controls: fake E8 targets 0x7c9485, 0x7cfb14, 0x7d02bf and 0x7d02c6 each have zero decoded E8 matches. RTTI class table has no class mapping for 0x7cd9f5, 0x7cda56 or 0x7c946e, so those two helper calls remain unregistered names rather than known object initializers.

## Q2: writer-body API roles

Verdict: B2 H2 free-side, B1 and B3 are not distinguishable by API plus field writes.

B1 0x7cf79c..0x7cf7bc: 7 rows, zero IAT calls, one tracked write 0x7cf79c 8325908bb70000 and dword ptr [0xb78b90], 0.
B2 0x7cf7e8..0x7cfb12: 264 rows, one IAT call 0x7cfaac ff157c127e00 targeting 0x7e127c, which resolves uniquely to KERNEL32.dll HeapFree hint 415. Tracked writes: 0x7cfb03 a3908bb700 mov [0xb78b90], eax and 0x7cfb08 8935888bb700 mov [0xb78b88], esi.
B3 0x7cfb13..0x7cfe1b: 275 rows, zero IAT calls, one tracked write 0x7cfe08 8325908bb70000 and dword ptr [0xb78b90], 0.

The direct call rows 0x7cfa3f call edi, 0x7cfa9a call edi, 0x7cfad6 call 0x7ca090, 0x7cfbdf call 0x7cfe1c and 0x7cfbee call 0x7cfecd are not IAT calls and are not assigned imported API names. No runtime call order is inferred.

## Lead recomputation

Script: /home/t628/projects/ra2-campaign-forge/_r346/lead/lead_recompute_full.py
Output: /home/t628/projects/ra2-campaign-forge/_r346/lead/lead_recompute_full.txt
Result: 28 positive assertions, 0 negative, ALL_LEAD_ASSERTIONS_PASS=True.

## Dispatch and audit record

Free HY4 executor 2129 requested 80 turns, actually used 51 turns, succeeded, elapsed 12.02 minutes and wait logged OVERTIME against the 8.0-minute budget.
Free HY4 executor 2130 requested 80 turns, actually used 15 turns, succeeded, elapsed 3.38 minutes, no OVERTIME.
Cross-family audit 2131 requested 65 turns. wait_subagents was terminated at 420 seconds with exit code 143 and no audit conclusion was returned. No audit claim is adopted. Exact-PID check confirmed no remaining audit or wait process.

## Hygiene

No gamemd.exe launch. No whole-text detail disassembly. No dynamic inference. No gate or FACT_INDEX modification. No orphan forensic process. Board archived before append: initial 263 lines, two earliest sections moved, R346 append starts from 154 lines. CR invariants checked: R14_COMMON 1081, LEAD_LOCK 137, LEDGER 337, STATUS_BOARD 0, BOARD_ARCHIVE 2952.
