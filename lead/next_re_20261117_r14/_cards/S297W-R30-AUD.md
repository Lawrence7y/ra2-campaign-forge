# S297W Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r297w/cardA/result.txt
_r297w/cardA/SUMMARY_A.md
_r297w/cardB/result.txt
_r297w/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these eight checks with PASS or FAIL and one line of concrete evidence each:
P1: do both cards report the expected corpus and PE hashes and row count, and are their result hashes internally consistent with the written result files.
P2: does Card A emit a complete whole-TSV census for operand token 0xb782c8, with exact rows, fake operand 0xb782c9 zero hits, and a direct-writer count that matches its listed rows.
P3: does Card A show the store near 0x7d06d2 and the dispatcher load at 0x7d06e8 in their ret-bounded context, with the aligned PE bytes a1c882b700 at the dispatcher load and a plus-one negative control that differs.
P4: does Card B list exactly three decoded direct call rows to 0x7d06e8 at 0x7c9461, 0x7d1063, 0x7d33df with bytes e882720000, e880f6ffff, e804d3ffff and fake target 0x7d06e9 zero hits.
P5: does Card B enumerate each call site full ret-bounded body, push sources and counts, gate compare and conditional branch, and decide whether a retry loop exists at each site consistently with its own listing.
P6: does Card B show the add 0xf and and 0xfffffff0 pair at sites two and three with exact bytes and source registers, and give site one argument setup without assuming equivalence.
P7: do both cards avoid runtime slot values, callback target identity, heap state, object identity and allocation success claims, and do their verdicts follow only from emitted output.
P8: do the two result files and summaries contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.

Write the final answer to _r297w/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P8 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
