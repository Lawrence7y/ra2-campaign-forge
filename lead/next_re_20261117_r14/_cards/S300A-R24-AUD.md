# R300a Audit - cross-family read-only recheck of cards A and B

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and by small bounded PE/TSV reads only.

Read these files when present:
- /home/t628/projects/ra2-campaign-forge/_r300a/cardA/result.txt
- /home/t628/projects/ra2-campaign-forge/_r300a/cardA/SUMMARY_A.md
- /home/t628/projects/ra2-campaign-forge/_r300a/cardB/result.txt
- /home/t628/projects/ra2-campaign-forge/_r300a/cardB/SUMMARY_B.md

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Answer these seven checks with PASS or FAIL and one line of concrete evidence each. Give exact addresses, counts or bytes. Do not speculate about runtime values or object identity.

P1: Are both writer rows c706885b7e00 at 0x499cc9 and c706a05b7e00 at 0x499da9 present in TSV, and do both function bodies reach ret 4 without an intervening ret?

P2: Are the first four little-endian dwords at PE 0x7e5b88 and 0x7e5ba0 different blocks, and do the first slot values resolve to TSV rows at 0x499cc0 and 0x499da0 respectively?

P3: Is 0x7e5b88 first-slot value 0x499cc0, whose body rewrites 0x7e5b88 into [esi], and is 0x7e5ba0 first-slot value 0x499da0, whose body rewrites 0x7e5ba0 into [esi]? State whether this is a self-referential initializer pattern.

P4: Are the two writes c70604217e00 at 0x45eb78 and c70670207e00 at 0x45eb9a inside one ret-delimited function, with no ret between them, and does 0x89ddc0 receive the object pointer at 0x45eba0?

P5: Do the first eight dwords at PE 0x7e2104 and 0x7e2070 form different blocks, and is 0x4115a0 actually the first slot of the 0x7e2104 block while 0x7bbaf0 is the second slot?

P6: Does TSV row 0x7bbaf0 read eax from [esi] then call dword ptr [eax + 0x78], and does TSV row 0x535cf0 perform jmp dword ptr [eax + 0x10]? Count these opcode-specific rows over the whole TSV.

P7: Do all eight PE anchors in the two card result files match the TSV byte columns at their addresses using VA minus 0x400000 as file offset, and do address+1 negative controls differ?

Write your final answer to /home/t628/projects/ra2-campaign-forge/_r300a/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P7 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
