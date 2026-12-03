# S296U Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r296u/cardA/result.txt
_r296u/cardA/SUMMARY_A.md
_r296u/cardB/result.txt
_r296u/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these eight checks with PASS or FAIL and one line of concrete evidence each:
P1: do both cards report the expected corpus and PE hashes and row count, and are their result hashes internally consistent with the written result files.
P2: does Card A emit every decoded E8 or E9 target 0x7c9442 with exact bytes, and does the thunk site 0x7c8e1d e820060000 appear in that set while fake target 0x7c9443 has zero hits.
P3: does Card A ret-bounded 0x7c9442 body have a first ret, direct call target set limited to the two previously known targets 0x7c946e and 0x7d06e8, and stack operand classes consistent with its own body listing.
P4: does Card B decoded direct-caller census for 0x7c8b3d match its emitted list and byte anchors, with fake target 0x7c8b3e zero hits.
P5: are the direct caller sets of 0x7c8b3d and 0x7c8e17 disjoint or overlapping exactly as Card B states, and are all claimed cross edges either present or absent in the emitted decoded-edge census.
P6: do PE bytes at 0x7c9442, 0x7c941f, 0x7c945d, 0x7c8b3d and 0x7c8e17 match the aligned byte anchors in the cards, with each address+1 negative control different.
P7: do both cards avoid runtime allocation success, object identity and heap-state claims, and do their verdicts follow only from emitted output.
P8: do the two result files contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.

Write the final answer to _r296u/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P8 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
