R323AC AUDIT - independent read-only cross-check of cards A and B

Role: audit. You have 50 turns; finish in one pass. Do NOT execute or modify executor scripts. Read only existing files under _r323/ac/cardA/, _r323/ac/cardB/ and the raw corpus _r281_lead/insn.tsv. Write one report to _r323/ac/audit/AUDIT.md with sha256 of each audited file and one line per claim with verdict AGREE / DISAGREE / UNSUPPORTED plus a concrete pointer (file:line or TSV address) for each non-AGREE. Never launch gamemd.exe. No backtick characters in any file you write.

Verify these claims independently with a single streaming command where possible:
A1 card A reports strict body line counts 105, 57, 102 for 0x7d482c, 0x7d4975, 0x7d58f0, and strict vptr-write candidates zero.
A2 card A reports strict global-ref rows 7, strict address-ref rows 84, strict vptr named hits zero and strict ref named hits zero.
A3 card A reports RTTI named candidates 4174 and 1285 named addresses, PE type-descriptor string matches zero, and verdict H3.
A4 card A negative control failures for 0x7d482d and 0x7d58f1 are real rows in the corpus and its factual note about PE dwords at 0x47cb90 is correct.
B1 card B reports three esi writes at 0x66d547, 0x671e41 and 0x671e86, and that all three esi-write addresses are decoded rows.
B2 card B reports zero indirect call/jmp in the ret fragment, single incoming edge for each tail block, and writer dominance of all three tail blocks.
B3 card B reports P2 literal assertion failed because 0x66fe06 reads [esi+0x13ec] and 0x66fe0c reads [esi+0x13e8]; verify exact operand rows.
B4 all six output files have zero CR bytes and zero backticks, and reported corpus/PE hashes match the raw files.

Return a short final message with task id, actual turns used, verdict counts and output path.
