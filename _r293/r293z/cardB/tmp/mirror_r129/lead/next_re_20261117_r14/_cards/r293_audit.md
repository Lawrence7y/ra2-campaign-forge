# R293 Audit - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Do not modify any file. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in your evidence. You are auditing two execution-card deliverables: /home/t628/projects/ra2-campaign-forge/_r293/r293p/cardA/cardA.py and cardA.txt; /home/t628/projects/ra2-campaign-forge/_r293/r293p/cardB/cardB.py and cardB.txt. Inputs are _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe.

Audit all 17 numbered claims below in ONE batched Python command that reads the TSV once, reads the PE bytes once, loads symbols once, and emits all verdicts and exact measured numbers in a single output file /home/t628/projects/ra2-campaign-forge/_r293/r293p/audit/audit.txt. Each claim must be labelled CONFIRMED, PARTIAL, or REFUTED with a one-line measured basis. Include at least 20 self-check lines. You may write one temporary audit script under the audit directory. Do not issue per-claim separate commands. Request 50 turns and finish in one pass.

Claims to audit:
1 EXE SHA256 equals 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and insn.tsv has 1392706 rows sorted ascending.
2 Exact call operand 0x7c8e17 appears 2832 times in insn.tsv.
3 Raw PE E8 rel32 references to 0x7c8e17 number 2832 and match the TSV call address set.
4 Under the 8-preceding-instruction window with early cut at ret/call, nearest-push classes are imm8 1062, imm32 544, register 1143, memory 0, other 0, no-push 83, summing to 2832.
5 All 11 known push 0x58 sites are recovered by the same rule, and push-58-then-call count is 11.
6 Site 0x5d5bd9 is absent from the 8-instruction window classification because its distance to call 0x5d5bf9 is 9 instructions.
7 Off-by-one call operand 0x7c8e18 count is zero, push 0x59 within any 8-instruction window before a 0x7c8e17 call is zero, and CCINIClass vtable 0x7e1af4 exists in symbols.json.
8 Bytes at 0x7c8e17 from PE and TSV are both 6a01ff742408e8200600005959c3.
9 Body boundary by first-ret rule for 0x7c8e17 is entry 0x7c8e17 and first ret 0x7c8e24, with 6 instructions.
10 Body boundary by first-ret rule for 0x7c9442 is entry 0x7c9442 and first ret 0x7c946a, and it contains calls to 0x7c946e and 0x7d06e8.
11 Body boundary by first-ret rule for 0x7c946e is entry 0x7c946e and first ret 0x7cd6a or the nearest ret reported by cardB; verify the actual ret address and instruction count independently.
12 Body boundary by first-ret rule for 0x7d06e8 is entry 0x7d06e8 and first ret reported by cardB; verify the actual ret address and instruction count independently.
13 0x7c9442 reads its size argument from [esp+4] and its flag argument from [esp+8] after the pushed flag by 0x7c8e17.
14 0x7c9442 tests eax from 0x7c946e and falls back to 0x7d06e8 only when that result is null or fails a comparison, as described in cardB.
15 Exact call-reference counts to 0x7c9442, 0x7c946e, and 0x7d06e8 from insn.tsv are all nonzero and off-by-one counts for 0x7c9443, 0x7c946f, and 0x7d06e9 are all zero.
16 The 0x7c9442 body contains at least one ret with no operand, and it does not contain a ret imm16 instruction before its first ret.
17 No conclusion in cardA or cardB claims runtime allocation addresses or source-level class names for the 0x58-byte object.

Output format: first a SUMMARY line with counts of CONFIRMED, PARTIAL, REFUTED. Then one section per claim: CLAIM n verdict, then a MEASURED line with exact values. Then SELF-CHECK lines. Finally list any additional finding not covered by the 17 claims and say whether it affects the execution-card conclusions. All output files LF only, zero CR, zero backticks.
