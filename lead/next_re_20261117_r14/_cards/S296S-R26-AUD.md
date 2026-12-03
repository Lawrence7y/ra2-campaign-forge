# S296S Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r296s/cardA/result.txt
_r296s/cardA/SUMMARY_A.md
_r296s/cardB/result.txt
_r296s/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these seven checks with PASS or FAIL and one line of concrete evidence each:
P1: are TSV rows 0x4115a9, 0x4115d9 and 0x41165f all present with bytes c70698217e00 writing 0x7e2198 to dword ptr [esi], and is the PE first dword of 0x7e2198 equal to 0x4115d0?
P2: is 0x4115d0 inside a single ret-delimited function body that contains a write to 0x7e2198 into [esi] and ends in ret 4?
P3: do the ret-delimited bodies containing 0x4115a0 and 0x411650 each also end in ret 4, and are the three bodies at 0x4115a0, 0x4115d0 and 0x411650 pairwise distinct ret-delimited functions?
P4: are the counts of TSV rows whose operand text contains 0x7e2198 exactly ten, with exactly three of them writing into [esi] at 0x4115a9, 0x4115d9 and 0x41165f?
P5: are the two writer rows 0x753a3a c70528d9b20098217e00 and 0x753aba c705f0d7b20098217e00 present, and do their operand global targets 0xb2d928 and 0xb2d7f0 differ?
P6: do the PE bytes at the anchors 0x7e2198, 0x4115d0, 0x4115a0, 0x411650, 0x753a3a and 0x753aba match the TSV byte columns where a TSV row exists, and do address+1 negative controls differ?
P7: does card B report exact nearest-preceding-ret and following-ret boundaries and direct call jmp other counts for all ten write addresses, with no guessed numbers and no runtime inference?

Write the final answer to _r296s/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P7 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
