# R296r Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r296r/cardA/result.txt
_r296r/cardA/SUMMARY_A.md
_r296r/cardB/result.txt
_r296r/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these seven checks with PASS or FAIL and one line of concrete evidence each:
P1: are both writer rows c706885b7e00 at 0x499cc9 and c706a05b7e00 at 0x499da9 present in TSV, and do both contiguous function bodies end in ret 4?
P2: is the count of TSV rows whose operand text contains 0x499cc0 or 0x499da0 exactly zero for direct call and jmp rows, and what are the nonzero other-mnemonic counts if any?
P3: are the PE first four dwords at 0x7e5b88 and 0x7e5ba0 different blocks, with first slot values 0x499cc0 and 0x499da0 respectively?
P4: are the two writes c70604217e00 at 0x45eb78 and c70670207e00 at 0x45eb9a inside one ret-delimited function with no ret between them?
P5: do the PE first 12 dwords at 0x7e2104 and 0x7e2070 have identical slots 1 through 11 and different slot0 values 0x4115a0 and 0x411650?
P6: do the complete TSV bodies of 0x4115a0 and 0x411650 each contain a write to 0x7e2198 into dword ptr [esi], and do they end in ret?
P7: do PE bytes at the eight anchors 0x499cc9, 0x499da9, 0x7e5b88, 0x7e5ba0, 0x45eb78, 0x45eb9a, 0x7e2104, 0x7e2070 match the TSV byte columns where a TSV row exists, and do address+1 negative controls differ?

Write the final answer to _r296r/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P7 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.