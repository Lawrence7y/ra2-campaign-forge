# R297Y Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file except your final audit_out.txt. Do NOT launch gamemd.exe. Do NOT use whole-text detail disassembly. Check claims only by reading produced evidence files and small bounded PE or TSV reads.

Read these files:
_r297y/cardA/result.txt
_r297y/cardA/SUMMARY_A.md
_r297y/cardB/result.txt
_r297y/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706. PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these nine checks with PASS or FAIL and one line of concrete evidence each:
P1: both cards report expected corpus and PE hashes and row count, and their reported result hashes match written result files.
P2: Card A emits exact operand-token census for the six installer addresses 0x499cc0, 0x499ce0, 0x499d00, 0x499da0, 0x499dc0, 0x499de0, both vtables 0x7e5b88 and 0x7e5ba0, and fake controls 0x499cc1, 0x499da1, 0x7e5b89, 0x7e5ba1; fake controls must have zero hits.
P3: Card A computes direct e8 call targets over the whole TSV and finds zero calls targeting any installer entry, with total e8 and call-mnemonic row counts shown.
P4: Card A dumps first 16 PE slots at both vtables, marks installer slot matches 0x499cc0 and 0x499da0 for 0x7e5b88 and 0x499da0 for 0x7e5ba0, and shows plus-one byte controls differ.
P5: Card B emits every c706 write of 0x7e5b88 or 0x7e5ba0 into [esi] with exact line, address, bytes and body start; counts 58 and 52 distinct bodies and reports the intersection of body-start sets.
P6: Card B emits exact-token counts for 0x499da0, 0x499cc0, 0x7c9430 and 0xb782c4 and zero-hit fake controls, classifying each real hit as call, c706, mov or other.
P7: Card B shows body starts and first call rows for bodies writing either vtable and explicitly states whether a single code body writes both vtables.
P8: both cards avoid runtime values, callback target identity, allocation success, object identity and heap state claims, and verdicts follow only from emitted output.
P9: both result files and both summaries contain zero CR bytes and zero backticks, and both summaries state requested versus actual turn count.

Write final answer to _r297y/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1 through P9 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
