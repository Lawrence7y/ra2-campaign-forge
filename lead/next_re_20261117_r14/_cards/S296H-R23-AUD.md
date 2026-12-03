# R296h Audit - cross-family read-only recheck of cards A and B

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT disassemble the whole .text with detail enabled. Check claims by reading the produced evidence files and by small, bounded PE/TSV reads only.

Read these files:
- /home/t628/projects/ra2-campaign-forge/_r296h/EVIDENCE_R296H.md
- /home/t628/projects/ra2-campaign-forge/_r296h/cardA/result.txt
- /home/t628/projects/ra2-campaign-forge/_r296h/cardA/SUMMARY_A.md
- /home/t628/projects/ra2-campaign-forge/_r296h/cardB/result.txt
- /home/t628/projects/ra2-campaign-forge/_r296h/cardB/SUMMARY_B.md
- /home/t628/projects/ra2-campaign-forge/_r296h/lead/lead_recompute_out.txt

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Answer these seven checks with PASS or FAIL and one line of concrete evidence each. Give exact addresses, counts or bytes. Do not speculate about runtime values or object identity.

P1: Are the three direct callers of 0x7d06e8 exactly {0x7c9461, 0x7d1063, 0x7d33df}, with encodings e882720000, e880f6ffff, e804d3ffff respectively, and does the TSV contain no fourth direct caller?

P2: At S1 0x7c9461, is the push immediately preceding the call actually push dword ptr [esp+4] at 0x7c945d, and is there an earlier push esi at 0x7c941f? Card A said the nearest esi write before its identified push is pop esi at 0x7c9415. Reconcile: does S1 have the add 0xf / and 0xfffffff0 alignment pattern anywhere in the 40-row window before the call? State the exact observed pushes.

P3: At S2 0x7d1063 and S3 0x7d33df, do both pushed-esi paths contain add esi,0xf followed by and esi,0xfffffff0 (encodings 83c60f and 83e6f0), at 0x7d103d/0x7d1040 and 0x7d338e/0x7d3391 respectively?

P4: Do the three post-call conditional jumps target three distinct addresses 0x7c9449, 0x7d0f75, 0x7d33fd, so there is no common convergence point among callers?

P5: For addresses 0x7d06be and 0x7d06e2, are direct call/jmp references zero, operand-text hits zero, and true fall-through predecessors zero (where a predecessor is only real if its instruction is not ret, jmp or any jcc)? Confirm by bounded scan.

P6: Are there exactly 4 references to slot 0xb782c8 in insn.tsv, with exactly one write at 0x7d06d2 mov [slot],eax and three reads at 0x7d06ca, 0x7d06e2, 0x7d06e8?

P7: Do all nine PE anchors in EVIDENCE_R296H.md match the TSV byte columns at their addresses, using VA minus 0x400000 as file offset, and do the address+1 negative controls differ?

Write your final answer to /home/t628/projects/ra2-campaign-forge/_r296h/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P7 line each starting with PASS or FAIL, then a short verdict on whether EVIDENCE_R296H.md Q1/Q2 conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
