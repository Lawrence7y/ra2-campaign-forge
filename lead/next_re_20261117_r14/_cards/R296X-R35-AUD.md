# R296X Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file except your final audit_out.txt. Do NOT launch gamemd.exe. Do NOT use whole-text detail disassembly. Check claims only by reading produced evidence files and small bounded PE or TSV reads.

Read these files:
_r296x/cardA/result.txt
_r296x/cardA/SUMMARY_A.md
_r296x/cardB/result.txt
_r296x/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706. PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these nine checks with PASS or FAIL and one line of concrete evidence each:
P1: both cards report expected corpus and PE hashes and row count, and their reported result hashes match the written result files.
P2: Card A enumerates all decoded rows from 0x7dce61 through 0x7dd0f7 and identifies exactly two branches 0x7dd095 and 0x7dd0a3 targeting 0x7dd0d0 that can skip call 0x7dd0b7.
P3: Card A traces gate 0x7dd095 to ebx defined by call 0x7dd089 and gate 0x7dd0a3 to eax defined by call 0x7c9430, with both reaching-definition chains shown; if either chain is incomplete mark FAIL.
P4: Card A shows the push operand lists before calls 0x7dd089 and 0x7dd0b7 and whether they are identical, with fake targets 0x7d10c3 and 0x7c9431 zero hits.
P5: Card B emits whole-TSV exact-token counts for 0x499cc0, 0x499da0, 0x7e5b88, 0x7e5ba0, and fake operands 0x499cc1, 0x499da1, 0x7e5b89, 0x7e5ba1.
P6: Card B identifies every ret-bounded body with a c706 write of 0x7e5b88 or 0x7e5ba0 into [esi], with exact write addresses and bytes; at minimum it must find the bodies at 0x499cc0, 0x499ce0, 0x499d00, 0x499da0, 0x499dc0, 0x499de0.
P7: Card B dumps the first 12 PE slots at 0x7e5b88 and 0x7e5ba0, identifies self-referential slots pointing back to installer bodies, and compares the arrays; plus-one byte controls at every quoted address differ.
P8: both cards avoid runtime values, callback target identity, allocation success, object identity and heap state claims, and verdicts follow only from emitted output.
P9: both result files and both summaries contain zero CR bytes and zero backticks, and both summaries state requested versus actual turn count.

Write final answer to _r296x/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P9 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
