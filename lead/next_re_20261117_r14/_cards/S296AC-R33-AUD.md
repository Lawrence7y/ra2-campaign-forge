# S296AC Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r296ac/cardA/result.txt
_r296ac/cardA/SUMMARY_A.md
_r296ac/cardB/result.txt
_r296ac/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these ten checks with PASS or FAIL and one line of concrete evidence each. Do all checks in one compact pass; do not spend turns on repeated single-point probes.
P1: do both cards report the expected corpus and PE hashes and row count, and are their reported result hashes internally consistent with the written result files.
P2: does Card A show the full ret-bounded body around 0x49ee10 with body start 0x49ee06 end 0x49ee56, entry instruction push esi, c706 store of 0x7e5c24 not 0x7e5bc4, and two calls to 0x7c8b3d.
P3: does Card A show the Blitter and RLEBlitter control bodies writing 0x7e5b88 and 0x7e5ba0 respectively with conditional call to 0x7c8b3d, and are the direct e8 call counts to 0x49ee10, 0x499cc0, 0x499da0 and the two fake targets all zero.
P4: is Card A verdict H2 justified by its own evidence, namely that the third slot0 body shape differs from the first two despite R296AB binding 0x7e5bc4 as the DynamicVectorClass char pointer vtable.
P5: does Card B emit a complete per-head census 58, 52, 13 for 0x7e5b88, 0x7e5ba0, 0x7e5bc4 with source-operand occurrences zero and fake controls zero.
P6: does Card B show 1482 rep movsd rows examined with zero windows containing any head token or any head as a load source, so H1 absence is measured not assumed.
P7: do the PE bounded seeks in both cards give slot0 dwords 0x499cc0, 0x499da0, 0x49ee10 at the three head addresses and thunk first four bytes 33c0c390 at 0x4c9150, with plus-one controls differing.
P8: are the two card conclusions mutually consistent, since Card A says the third slot0 body is a distinct constructor shape while Card B says no head is bulk template copied and all head references are single-slot stores.
P9: does each card avoid claiming runtime slot values, callback target identity, allocation success, object identity or heap state, and are verdicts drawn only from emitted output.
P10: do both result files and both summaries contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.

Write the final answer to _r296ac/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P10 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
