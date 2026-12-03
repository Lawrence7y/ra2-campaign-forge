# S296V Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r296v/cardA/result.txt
_r296v/cardA/SUMMARY_A.md
_r296v/cardB/result.txt
_r296v/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these nine checks with PASS or FAIL and one line of concrete evidence each:
P1: do both cards report the expected corpus and PE hashes and row count, and are their result hashes internally consistent with the written result files.
P2: does Card A emit the exact three TSV references to 0xb782c4 at 0x7c9430, 0x7d1059 and 0x7d33d5, with fake operand 0xb782c5 zero hits and a direct-writer count of zero.
P3: does Card A show both cmp sites followed within sixteen rows by a decoded call to 0x7d06e8 at 0x7d1063 and 0x7d33df, while the push site 0x7c9430 supplies the global as bridge first argument and the thunk 0x7c8e17 pushes literal 1.
P4: does Card B list exact first ret boundaries for 0x7c946e and 0x7d06e8, and enumerate every conditional jump, eax write, call and ret in each ret-bounded body consistently with its own listing.
P5: does Card B show the bridge comparison at 0x7c9457 between [esp+8] and eax after the call to 0x7c946e, and show the dispatcher callback at 0x7d06f5 as an indirect call eax.
P6: do PE bytes at 0x7c9430, 0x7d1059, 0x7d33d5, 0x7c8e17, 0x7c946e, 0x7d06e8 and 0x7c9457 match the cards claimed aligned anchors, with each address+1 negative control different.
P7: do both cards avoid runtime flag values, callback target identity, heap state, object identity and allocation success claims, and do their verdicts follow only from emitted output.
P8: do the two result files and summaries contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.
P9: does the independent known-fact set hold: exactly three global 0xb782c4 rows, exactly three decoded call rows to 0x7d06e8 at 0x7c9461, 0x7d1063, 0x7d33df, and PE bytes at 0x7c946e beginning 56 and at 0x7d06e8 beginning a1c882b700.

Write the final answer to _r296v/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P9 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
