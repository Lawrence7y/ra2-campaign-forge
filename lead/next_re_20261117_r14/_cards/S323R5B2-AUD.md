# S323 R5B2 Audit - consumer tail body and vtable cross-check

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Read only the produced result files, evidence scripts, the TSV, the PE and symbols.json. Do not edit executor files or invariant files.

Task: independently audit the two executor outputs from S323 R5B2.
Card A at _r323_ab/cardA claims H1: target rows 0x66fe06, 0x66fe0c and 0x66fe26 share one ret body 0x66d527..0x671e8b with 5069 rows and two rets; esi established once at 0x66d547 mov esi,ecx with no rewrite through 0x66fe26; whole-corpus base-esi census at 0x13e8 and 0x13ec has exactly 5 rows (2 parent writes, 3 consumer accesses).
Card B at _r323_ab/cardB claims H1: PE slots at 0x7e4e78 are seven nonnull values ending with zero at 0x7e4e94, matching symbols ?$DynamicVectorClass@H; anchors 0x477df3, 0x477df9, 0x477e00 exact; direct call counts to the seven 0x7e4e78 slot targets are all zero; no slot or anchor lies in the consumer body.

Audit requirements: one Python script at _r323_ab/audit/evidence.py emits once to _r323_ab/audit/result.txt.
1. Independently recompute Card A: exact target rows and their nearest rets, the common body bound, every esi-defining row between body start and 0x66fe26, the whole-corpus base-esi census for 0x13e8 and 0x13ec with base parsing, and comparison of displacement bytes to the two parent writes. State AGREE or DISAGREE with exact numbers. Watch for push esi or pop esi being miscounted as base-defining writes.
2. Independently recompute Card B: PE slot dwords for both vtables from a parsed section table, symbols.json exact list equality, exact anchor rows and fake-address absence, whole-corpus direct call cross references to all seven 0x7e4e78 slot targets, and overlap of any slot or anchor with the consumer body. State AGREE or DISAGREE with exact numbers.
3. Verify TSV, PE and symbols hashes, physical line count 1392706, parse failures zero, and LF-only zero-CR zero-backtick output files.
4. Final summary _r323_ab/audit/SUMMARY_AUDIT.md with verdict on each card, exact counts, and requested-versus-actual turn count if available.
All files LF only, zero CR and zero backticks.

