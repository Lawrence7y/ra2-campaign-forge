# R293T Audit - deepseek-v4.1-flash - auditor - 50 turns

Read-only cross-family audit on t628. Do NOT write any file except your final audit.txt under /home/t628/projects/ra2-campaign-forge/_r293/r293t/audit/. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere. Budget 50 turns: produce the full audit in ONE pass, do not grind claims one by one. Independently re-measure from _r281_lead/insn.tsv, out/reverse/symbols.json and ra2bench/gamemd.exe raw bytes; do not trust the executor outputs without checking.

Executor claims to verify (label each C1..C8 CONFIRMED / PARTIAL / REFUTED with measured evidence):

C1 EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; insn.tsv has 1392706 rows in strictly ascending address order; symbols.json has 988 classes and 954 distinct vtable_va values including 0x7eed20.

C2 Function containing 0x490556 has entry 0x490490 (push esi, bytes 56), first ret 0x490b8a (c3), 630 instructions. The four strict sites have these exact bytes: 0x490556 = 8b4e38 3bcf 7406, 0x5d7f56 = 8b4e38 85c9 7406, 0x5f1966 = 8b4e38 3bcf 7409, 0x5d5d59 = 8b4e38 3bcb 7406.

C3 The window 0x4904a6..0x4908c8 contains zero backward conditional jumps and is not a runtime loop; it is a compiler-unrolled cleanup sequence. It contains 56 ff10/ff12 register-indirect calls, all through displacement 0, and stores zero back to [esi+0x38] at 0x490563.

C4 The 0x38 clause at 0x490556 reads ecx=[esi+0x38], compares ecx against edi, edi is provably zero from xor edi,edi at 0x490494, so this is a member-vs-zero null check. The taken je branch at 0x49055b targets 0x490563 which skips the indirect call; the fall-through does mov eax,[ecx] then call [eax].

C5 At 0x5d7f56 the comparison is test ecx,ecx (self-null check) and at 0x5f1966 it is cmp ecx,edi with edi provably zero from xor edi,edi at 0x5f1964; at 0x5d5d59 it is cmp ecx,ebx with ebx provably zero from xor ebx,ebx at 0x5d5d25. No site is a member-to-member comparison.

C6 Whole-TSV census of strict pattern where instruction 1 is mov r32,[r32+0x38] (any base register, exactly 0x38 displacement), instruction 2 is cmp or test on the loaded register, instruction 3 is a conditional jump: second-instruction byte 3bcf occurs 3 times (0x490556, 0x59e2f2, 0x5f1966), 85c9 occurs 16 times, 3bcb occurs 4 times. Note that if restricted to first bytes exactly 8b4e38 the counts become 3bcf=2 and 85c9=8; state which definition matches the claim and whether the 0x59e2f2 case is a genuine strict site.

C7 No immediate matching a symbols.json vtable_va appears in function 0x490490, no store to displacement 0 of a register occurs there, and no push immediate in 0x10..0x2000 occurs there. Therefore class identity of the +0x38 pointee in that function is statically undecidable.

C8 All conclusions are static-only; no claim asserts heap addresses or runtime dynamic types. Any runtime address, dynamic type, or indirect call target would require win-main and is not claimed here.

Also check E1..E9 of the executor cardA.txt and cardB.txt for any numeric or logical inconsistency you can find in a single pass, and report at most 10 additional numbered findings F1..F10 with severity. End with an overall verdict: PASS (all core claims confirmed) or FAIL.

Use capstone detail only on individual hit addresses; never disassemble the whole .text with detail=True; use linear TSV scans instead. Verify each bytes quote against raw PE bytes via a correct PE section table parse. Report PASS and FAIL counts of your own self-checks.
