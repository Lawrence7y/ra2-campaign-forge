# S301A Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r300b/cardA/result.txt
_r300b/cardA/SUMMARY_A.md
_r300b/cardB/result.txt
_r300b/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these eight checks with PASS or FAIL and one line of concrete evidence each:
P1: do both cards report the expected corpus and PE hashes and the row count, and are their reported result hashes internally consistent with the written result files.
P2: does Card A emit a complete whole-TSV census for operand token 0xb782cc with four exact rows, fake operand 0xb782cd zero hits and a direct-writer count of two that matches the listed rows.
P3: does Card A show all four hits in one ret-bounded body whose function-entry row is 0x7d10c2, and list exactly six decoded direct calls to 0x7d10c2 with exact addresses.
P4: does Card B list a ret-bounded body starting at 0x7d10c2 with every row printed, and does it report branch targets that leave that first-ret body rather than claiming all targets are inside it.
P5: does Card B show both stores gated by test eax,eax with indirect calls 0x7e12a8 and 0x7e12b0 respectively, and the conditional polarities je to the bypass address.
P6: does Card B show the dispatch load at 0x7d114d followed by cmp eax,2 and cmp eax,1 with the two arms calling 0x7d12e6 and 0x7e12b0 respectively, and does it give the actual call-site window counts.
P7: does each card apply the PE plus-one negative controls and fake-target controls without claiming runtime slot values, callback target identity, allocation success, object identity or heap state, and are verdicts drawn only from emitted output.
P8: do both result files and both summaries contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.

Write the final answer to _r300b/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P8 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
