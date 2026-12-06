# R331 Static Main Attack Evidence

Round R331, 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. Corpus TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

## Questions and verdicts

Q1: what are 0x7d140b and 0x7c9430, the two eax producers used by R330 field-0x50 chains. Verdict: both H2 resource-allocation helpers, not constructors. 0x7d140b has strict owner 0x7d140b..0x7d1470 with 37 rows, one register-indirect write at 0x7d145a and one field write at 0x7d1456, zero vptr-like immediate writes in its own body; its allocation-family evidence is in callee 0x7d3374 and a vptr-like store exists only in callee 0x7d13fc at 0x7d13fc bytes c7405020cb8700 mov dword ptr [eax+0x50],0x87cb20. 0x7c9430 has strict owner 0x7c9430..0x7c9440 with 5 rows and one direct call to 0x7c9442; decoded helper bodies 0x7c9442 and 0x7c946e show size alignment and allocator-family indirect calls. Full call-site counts are 18 and 54.

Q2: do the two direct callers 0x7dc703 and 0x7cd904 consume the owner returns in the same way. Verdict H1 same immediate consumption pattern, narrowly: both call sites are followed by two pop ecx rows (0x7dc708/0x7dc709 and 0x7cd909/0x7cd90a), no eax use after the owner call, and zero field-0x50 accesses in either strict caller body. This is an immediate-pattern statement only. It does not prove runtime object identity.

## Auditor cross-check and lead recomputation

Three free HY4 cards at 80 requested turns: task 2069 executor A used 24 harness turns 6.27 min for Q1, task 2070 executor B used 19 harness turns 3.75 min for Q2, task 2071 auditor used 77 harness turns 21.47 min with OVERTIME and returned AGREE 13 DISAGREE 0 UNSUPPORTED 0. All three requested 80 turns. The first wait command exceeded the 600 second foreground limit; the final recovery succeeded and left no orphan wait process.

Lead re-derived every audit claim after the auditor finalized. The final audit returned 13 AGREE, 0 DISAGREE and 0 UNSUPPORTED. Lead independently verified exact rows, PE prefixes, ret bounds, write classifications, post-call pop signatures, body bounds of 26 rows for 0x7dc703 and 80 rows for 0x7cd904, the audit tally and output hygiene. V1 AGREE confirms no runtime or constructor overreach in the final verdicts.

Lead rule-D script _r331/lead/ruleD_recompute_r331.py: 47/47 PASS positive; negative control flips the row-count assertion and yields 46/47 PASS with NEG_RESULT FAIL. It independently verifies hashes, row count, exact rows, ret bodies, pe prefixes, caller pops, audit tally, hygiene and negative control. All evidence files are LF only with zero CR and zero backticks. No orphan process at closeout.

## Artifacts

_r331/QUESTIONS.md, _r331/cardA/evidence.py, result.txt, SUMMARY_A.md; _r331/cardB/evidence.py, result.txt, SUMMARY_B.md; _r331/audit/evidence.py, result.txt; _r331/lead/ruleD_recompute_r331.py, ruleD_positive.out, ruleD_negative.out; EVIDENCE_R331.md.
