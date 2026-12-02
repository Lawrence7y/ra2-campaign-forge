# R293U Audit - deepseek-v4.1-flash - auditor - 50 turns

Read-only cross-family audit on t628. Do NOT write any file except your final audit.txt under /home/t628/projects/ra2-campaign-forge/_r293/r293u/audit/. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere. Budget 50 turns: produce the full audit in ONE pass, do not grind claims one by one. Independently re-measure from _r281_lead/insn.tsv, out/reverse/symbols.json and ra2bench/gamemd.exe raw bytes; do not trust executor outputs without checking. Use capstone detail only on individual hit addresses, never whole .text; use linear TSV scans instead. Compute PE raw bytes with a correct section table parse.

Executor claims to verify. Label each C1..C10 CONFIRMED / PARTIAL / REFUTED with measured evidence.

C1 EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; image base 0x400000; insn.tsv 1392706 rows strictly ascending; symbols.json 988 classes and 954 distinct vtable_va including 0x7e5358 -> ConvertClass.

C2 Card A: function 0x490490 has preceding ret 0x490488, 7 alignment nops, first ret 0x490b8a, 630 instructions. The window 0x4904a6..0x4908c8 has exactly 56 indirect calls ff10/ff12 by TSV and raw byte proto; all are disp0.

C3 Card A: all 56 indirect calls follow mov ecx,[esi+disp] then cmp ecx,edi then je then mov eax|edx,[ecx] then push 1 then call [reg] then mov [esi+disp],edi. Report exact displacement set and count distinct values; confirm whether 0x38 is present and 0x178 absent.

C4 Card A: constructor 0x48e740 initializes exactly these 56 displacement slots, installs vtable 0x7e5358 into [esi] at 0x48e93b, and has push 0x100 followed by store to +0x178. Therefore the 56 slots belong to ConvertClass member-object family while concrete pointee classes remain statically undecidable.

C5 Card B: function 0x59d510 has preceding ret 0x59d506, 7 nops, first ret 0x59e533, 1008 instructions. Raw bytes 0x59e2ea = 8b4c1138 and 0x59e2f2 = 8b4838; TSV operands are ecx,[ecx+edx+0x38] and ecx,[eax+0x38].

C6 Card B: at 0x59e2ea, ecx is from 0x59e2e5 shl ecx,4 (arithmetic chain) and edx is from 0x59e2c2 mov edx,[0xabed10] (global load, not compile-time constant), with no edx destination write between 0x59e2c2 and 0x59e2ea. At 0x59e2f2 ecx is overwritten by [eax+0x38].

C7 Card B: at 0x59e2ee the comparison is cmp ecx,esi with esi from 0x59e29e mov esi,[ebx+0x308], so it is NOT a proven zero register; at 0x59e2f5 the comparison is cmp ecx,edi with edi zeroed at 0x59e2e8 xor edi,edi, so the scalar site is a strict null check. Neither branch has a ff /2 indirect call; the only direct call in 0x59e2c0..0x59e330 is 0x59e30f -> 0x578290.

C8 Card B census: all SIB +0x38 loads followed by cmp/test and jcc = 30; strict_sib_count = 13; scalar 8b4e38 total = 77; strict scalar count = 16. Check the definition of strict: count only sequences where the second instruction tests or compares the SAME register loaded by the first instruction against a proven zero register or itself, and the third is a conditional jump. State whether the listed 13 entries really satisfy that definition, listing any that do not.

C9 Card B conclusion: the indexed form reads offset 0x38 of an effective address base+index with scale 1, where base and index come from different computations; same-byte-offset family is confirmed, but array/element-stride interpretation is statically undecidable without runtime values and struct layout. No runtime address or dynamic type is asserted.

C10 Both executor reports and scripts are LF only, zero CR, zero backticks, and they write only under their own card directories. Report any numeric or logical inconsistency you find in a single pass as at most 10 numbered findings F1..F10 with severity. End with an overall verdict: PASS (all core claims confirmed) or FAIL.
