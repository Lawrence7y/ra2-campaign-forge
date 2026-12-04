# R296Z Audit Card - read-only audit of cards A and B

You are a cross-family read-only auditor. Requested budget: 50 turns. Do NOT modify any file except _r296z/audit/audit_out.txt. Do NOT launch gamemd.exe. Do NOT use whole-text detail disassembly. You audit the two executor scripts and their results after they exist.

The two cards are lead/next_re_20261117_r14/_cards/R296Z-R37-A.md and R296Z-R37-B.md. Executor outputs are _r296z/cardA/evidence.py, _r296z/cardA/result.txt, _r296z/cardA/SUMMARY_A.md and _r296z/cardB/evidence.py, _r296z/cardB/result.txt, _r296z/cardB/SUMMARY_B.md.

In ONE command (one script invocation) perform all checks and write _r296z/audit/audit_out.txt:
P1 verify all four output files are LF-only with zero CR and zero backticks; report byte counts, LF counts and sha256 of each file.
P2 independently assert sha256 of _r281_lead/insn.tsv and ra2bench/gamemd.exe and the 1392706 row count and ImageBase 0x400000; report each result.
P3 independently recompute exact-token counts from the corpus for 0x7e5b88, 0x7e5ba0, 0x7e5b89, 0x7e5ba1, 0xb782c4, 0xb782d8, 0xb782c5, 0xb782d9, 0x7c9430 and 0x7c8b3d; compare with values each result.txt claims; report PASS or FAIL.
P4 independently recompute c706 write counts into [esi] of 0x7e5b88 and 0x7e5ba0 and the number of distinct ret-bounded bodies and their intersection; compare with card A claims; report PASS or FAIL.
P5 independently recompute the first-10-bodies prefix signature histograms of card A from the same definition used in the card, or if the card result does not include enough detail to recompute, report INSUFFICIENT and identify exactly which fields are missing.
P6 independently recompute classification of 0xb782c4 and 0xb782d8 hits by mnemonic and operand position and the number of destination writes; compare with card B claims; report PASS or FAIL.
P7 independently read PE bytes at 0xb782c4, 0xb782d8, 0x7c9430, 0x7c8b3d, 0x7c9442 and 0x7c93e8 with a bounded pefile-based VA-to-file mapping, report section names, writable flags and the 16-byte hex dumps; compare with card B claims; report PASS or FAIL.
P8 verify the verdict formulas in both SUMMARY files against the actual measured numbers; report PASS or FAIL.
P9 report harness turn counts if they appear in the result files, note any mismatch with the 80 and 50 requested budgets, but do not treat a turn-count mismatch as a measurement failure.
P10 report whether either result.txt states its own sha256; if absent, call it a bookkeeping observation, not a measurement failure.

Use at most 50 turns total. Finish in one pass and return a compact final message with the P1-P10 verdicts. No runtime claims.
