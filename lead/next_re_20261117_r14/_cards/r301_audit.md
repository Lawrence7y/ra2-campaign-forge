R301 AUDIT: independent read-only audit of R301 execution cards

Role: audit. You have at most 50 turns and must finish in one pass. Do not execute or rewrite the card scripts; read existing evidence files and optionally sample raw rows from _r281_lead/insn.tsv with direct commands. Do not start gamemd.exe. Do not modify gates or invariants.

Audit these statements with verdict PASS, REFUTED, or UNSUPPORTED. For every non-PASS give one concrete counter-evidence pointer, either file:line or a TSV address.

P1 Card A reports exactly 3 decoded direct calls to 0x7cfb13 at 0x7c9484, 0x7d0fb6, and 0x7d33ab, with fake target 0x7cfb14 having zero calls.
P2 Card A body boundary for 0x7cfb13 ends at first ret 0x7cfe1b, and the body contains a read of 0xb78b8c at 0x7cfb63 and a write at 0x7cfc08.
P3 Card A demonstrates compare operands against [0x87c584] at 0x7c9473, 0x7d0f9a, and 0x7d339b, and classifies all three callers PROVEN_BOUNDED.
P4 Card A reports 437 cited instruction addresses with 437 PE matches and 0 mismatches, and 4 controls all PASS.
P5 Card B reports body hashes for dispatcher 0x7cfb13, cleanup 0x7cf6ed, and free path 0x7cf7e8, and the lead-side recompute confirms those hashes from insn.tsv row bytes.
P6 Card B initializer at 0x7cf77f writes base pointer from HeapAlloc into 0xb78b98 at 0x7cf794 and into 0xb78b8c at 0x7cf7ac; it does not write immediate 1 into 0xb78b8c.
P7 Card B finds 0x7cfaf8 writes 0xb78b8c from ecx and 0x7cfb03 writes 0xb78b90 from eax, and dispatcher 0x7cfb63 reads 0xb78b8c for the walk.
P8 Card B reports capacity equality 16 multiplied by 0x14 equals 0x140 and controls 2 out of 2 PASS; lead recompute confirms arithmetic 16*0x14=0x140.
P9 Both card summaries and reports are LF-only and contain zero backtick bytes.
P10 Lead recompute file _r301/lead_recompute.txt reports 26 PASS and 0 FAIL, and its dispatch_calls_3 check uses the TSV text operand 0x7cfb13 rather than a raw displacement hex string.

Write one report to _r301/audit/AUDIT.md containing sha256 of each audited file, one line per statement with verdict and pointer, and a summary count of PASS, REFUTED, UNSUPPORTED. Use direct shell commands only; do not write scripts into _r301/audit. Return a short final report with path and verdict counts.
