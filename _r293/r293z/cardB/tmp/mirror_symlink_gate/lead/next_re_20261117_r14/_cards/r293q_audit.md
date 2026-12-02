# R293Q Audit - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Do not modify any file. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in your evidence. Audit these two deliverables: /home/t628/projects/ra2-campaign-forge/_r293/r293q/cardA/cardA.py and cardA.txt; /home/t628/projects/ra2-campaign-forge/_r293/r293q/cardB/cardB.py and cardB.txt. Inputs are _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe.

Audit all 16 numbered claims below in ONE batched Python command that reads the TSV once, reads PE bytes once, loads symbols once, and emits all verdicts and exact measured numbers in a single output file /home/t628/projects/ra2-campaign-forge/_r293/r293q/audit/audit.txt. Each claim must be labelled CONFIRMED, PARTIAL, or REFUTED with a one-line measured basis. Include at least 20 self-check lines. You may write one temporary audit script under the audit directory. Do not issue per-claim separate commands. Request 50 turns and finish in one pass.

Claims to audit:
1 EXE SHA256 equals 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; insn.tsv has 1392706 rows sorted ascending; symbols.json has 988 classes.
2 First ret of 0x5d5b60 is 0x5d5d1d with 135 instructions, and first ret of 0x5d67b0 is 0x5d688d with 71 instructions.
3 Inside those two bodies there are exactly four dword stores to displacement +0x38: at 0x5d5bde, 0x5d681d, 0x5d5c32, 0x5d6839, with the first two storing zero and the latter two storing a register value. Verify the exact opcodes and destination operands.
4 The +0x38 stores do not use an immediate vtable value 0x7eed20 or 0x7e1af4; the slot-0 vptr installs inside those bodies are 0x5d5be1 writing 0x7eed60, and 0x5d5c23 plus 0x5d6826 writing 0x7e1af4. Verify with raw bytes from PE and TSV.
5 The lazy guard is xor ebx,ebx at 0x5d67b7, cmp dword ptr [edi+0x38],ebx at 0x5d67bd, jne 0x5d6885 at 0x5d67c0, and the guarded path contains at least one +0x38 store.
6 Byte sequence c70620ed7e00 is not at 0x5d6839 but is at 0x5d8713 in both PE and TSV, and 0x5d6839 is 897738 mov [edi+0x38],esi. Verify both addresses byte by byte.
7 symbols.json contains zero classes with vtable_va exactly 0x7eed20, and vtable 0x7eed20 slot functions match the vfuncs list of class ?$DynamicVectorClass@PAVMultiplayerGameMode@@ exactly for all seven slots. Verify the class name and list all seven function addresses.
8 The dword at 0x7eed18 decodes to an ASCII string MultiplayerDialogSettings and the RTTI chain at vtable-4 is COL 0x806f28, type descriptor 0x8307f0, name ?$DynamicVectorClass@PAVMultiplayerGameMode@@@@. Verify raw bytes and decoded strings.
9 The eighth dword at 0x7eed3c equals 0x806f58 and is the COL field of the adjacent vtable at 0x7eed24, not an eighth virtual function slot. Verify the adjacent vtable bytes and symbols.json entry if present.
10 TSV has zero direct call instructions with operand 0x5d8110, and zero direct calls with operand 0x7eed20.
11 In the 0x5d5b60 and 0x5d67b0 bodies, +0x38 is read at least five times total, and none of those reads is used as the target of an indirect call dword ptr [reg] within the next three instructions. Verify all read sites.
12 At 0x5d685a, the value loaded from [edi+0x38] is passed as ecx to a direct call to 0x4741f0. Verify bytes at 0x5d685a and the call target.
13 The +0x38 field in CCINIClass bodies is a member pointer to a separately allocated object rather than CCINIClass's own primary vptr. Assess this as CONFIRMED only if the byte evidence in claims 3, 4, and 12 supports it; otherwise PARTIAL or REFUTED.
14 Card A and Card B do not claim runtime heap addresses, source-level CCINIClass member names, or that 0x58 is a byte count.
15 All output files are LF only with zero CR and zero backtick characters, and both Python scripts compile with py_compile.
16 The cards' self-check counts are cardA 40 PASS / 0 FAIL and cardB 46 PASS / 0 FAIL. Independently rerun both scripts and compare their actual final counts.

Output format: first a SUMMARY line with counts of CONFIRMED, PARTIAL, REFUTED. Then one section per claim: CLAIM n verdict, then a MEASURED line with exact values. Then SELF-CHECK lines. Finally list any additional finding not covered by the 16 claims and say whether it affects the execution-card conclusions. All output files LF only, zero CR, zero backticks.
