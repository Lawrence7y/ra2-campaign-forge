# R324 Audit - independent cross-check of cards A and B

Role: audit. You have 50 turns; finish in one pass. Do NOT execute or modify executor scripts. Read only existing files under _r324/a/, _r324/b/ and the raw corpus _r281_lead/insn.tsv plus ra2bench/gamemd.exe. Write one report to _r324/audit/AUDIT.md with sha256 of each audited file and one line per claim with verdict AGREE / DISAGREE / UNSUPPORTED plus a concrete pointer for each non-AGREE. Never launch gamemd.exe. No backtick characters in any file you write.

Verify these claims independently with a single bounded streaming pass where possible:
A1 card A reports the exact 5069-row fragment, exact rows for 0x66d547, 0x66fe06, 0x66fe0c and 0x66fe26, and complete esi and ecx write counts.
A2 card A reports the baseline and writer-removed CFG block counts, edge counts, reachability, dominator membership and bypass reachability for each tail block.
A3 card A reports all direct calls, indirect call or jmp rows and the may-clobber conclusion; verify that no unresolved indirect row is omitted.
A4 card A PE anchors and the positive and negative controls are real and correctly classified.
B1 card B reports per-global totals, writes, reads, address-only rows and distinct owner counts for 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4.
B2 card B attributes every reference to a nearest-ret owner window and identifies any decoded store to 0x87cba4 and any base-register establishment.
B3 card B PE anchors, raw dwords and the positive and negative controls are real and correctly classified.
B4 both cards report the correct corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, row count 1392706 and PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; all six output files have zero CR and zero backticks.
B5 verdicts A and B follow only from emitted evidence and no runtime or dynamic inference is smuggled into either summary.

Return a short final message with task id, actual turns used, verdict counts and output path.
