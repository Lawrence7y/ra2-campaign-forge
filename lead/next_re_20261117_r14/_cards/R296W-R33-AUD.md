# R296W Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file except your final audit_out.txt. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files:
_r296w/cardA/result.txt
_r296w/cardA/SUMMARY_A.md
_r296w/cardB/result.txt
_r296w/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these nine checks with PASS or FAIL and one line of concrete evidence each:
P1: do both cards report the expected corpus and PE hashes and row count, and are their reported result hashes internally consistent with the written result files.
P2: does Card A emit exactly six decoded direct call rows to 0x7d10c2 at 0x7c98e7, 0x7cb106, 0x7d3793, 0x7d37bb, 0x7dd089, 0x7dd0b7, and fake target 0x7d10c3 zero hits.
P3: does Card A show that body 0x7d36d5 to 0x7d3858 contains exactly the pair 0x7d3793 and 0x7d37bb, and body 0x7dce61 to 0x7dd0f6 contains exactly the pair 0x7dd089 and 0x7dd0b7.
P4: does Card A enumerate exactly two branch rows 0x7dd095 and 0x7dd0a3 between the second pair with target 0x7dd0d0 beyond the second call, and report the second call unreachable from the first in that body under its stated static rules.
P5: does Card B emit the whole-TSV exact-token census with five references to 0x7e12d4 at 0x7d34d3, 0x7d36e9, 0x7d6b5a, 0x7da82f, 0x7dcf04 and zero rows on fake operand 0x7e12d5.
P6: does Card B emit exactly three direct call rows to helper 0x7d9729 at 0x7d136f, 0x7d376f, 0x7d6bb9 with zero rows on fake target 0x7d972a.
P7: does Card B classify four slot references as call dword ptr and one as jmp dword ptr, and do its bounded PE bytes begin ff15 at all four call sites and ff25 at 0x7dcf04, with plus-one controls differing.
P8: do both cards avoid runtime values, callback target identity, allocation success, object identity and heap state claims, and do their verdicts follow only from emitted output.
P9: do the two result files and summaries contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.

Write the final answer to _r296w/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P9 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
