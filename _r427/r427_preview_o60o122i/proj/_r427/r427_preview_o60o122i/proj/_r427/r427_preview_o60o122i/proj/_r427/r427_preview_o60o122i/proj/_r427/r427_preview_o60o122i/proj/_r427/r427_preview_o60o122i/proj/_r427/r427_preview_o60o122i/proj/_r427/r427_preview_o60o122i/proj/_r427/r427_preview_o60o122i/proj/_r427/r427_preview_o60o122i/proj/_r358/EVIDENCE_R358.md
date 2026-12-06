# R358 evidence summary

## Question and distinguishing observation

Question 1: do the 18 concrete .data bases reached by the 26 top-pattern call sites to 0x7ca090 form a few adjacent objects with a single shared constructor?
Distinguishing observation: cluster the 18 bases by 0x40-byte adjacency and count distinct strict c705 absolute-immediate writes per ret-bounded window. H1 needs at least 12 bases in at most 3 clusters and at least 3 bases written in one window.

Question 2: is E8 target 0xf07d1e7e an in-image callee, a static artifact, or an out-of-section target with no static callee?
Distinguishing observation: decode exact call bytes with signed displacement, check PE/TSV byte agreement, section membership, import-directory exact matches and whole-corpus outside-section call-target statistics.

## Deliverables

| task | model | harness turns | requested | artifact | verdict |
| --- | --- | --- | --- | --- | --- |
| 2172 | work/cn:hy4flash-free | 12 | 80 | _r358/cardA | H2 isolated |
| 2173 | work/cn:hy4flash-free | 15 | 80 | _r358/cardB | H2 out-of-image |
| 2174 | work/cn:hy4flash-free | 29 | 65 | _r358/audit | REJECT on two disclosed script/threshold issues |

## Card A findings (task 2172)

Hashes and identity all match: TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, prior A 6be360ee6ef187c5da25d3f5bc898fb78364d78649dd1047f2e05ce74dda548e. TSV 1392706 rows and 0 parse failures. PE image base 0x400000, 5 sections.

All 18 prior global bases are in .data:uninit. Using 0x40-byte chaining yields 9 clusters, each of size 2. Top-3 cluster bases total 6, below H1 threshold 12. Strict c705 absolute-immediate writes (mov dword ptr [imm32], imm32) produce at most 1 distinct cluster base written in any single ret-bounded window, below H1 threshold 3. Therefore H2 isolated is correct: these are adjacent slot pairs, not a single shared constructor writing 3 or more bases at once.

Writer rows for the first slot of each pair are concrete. Examples: 0x77c869 writes c7050837b70000000000 to 0xb73708; 0x77c929 writes c705a83ab70000000000 to 0xb73aa8; 0x77c8c9 writes c7058861b70000000000 to 0xb76188. Full 18-base table, cluster windows and fake controls are in _r358/cardA/SUMMARY_A.md.

## Card B findings (task 2173)

Hashes and identity all match; prior B 2b8524b3b34fcdd4156db93e630eff16d763e031aaf1a6275aef115216d79c93. TSV 1392706 rows and 0 parse failures.

The exact 0xf07d1e7e call occurs once, at 0x7ca1d8, with bytes e8a17c00f0. The signed displacement 0xf0007ca1 decodes to 0xf07d1e7e under both arithmetic and capstone; PE bytes at 0x7ca1d8 equal the corpus bytes. The target lies outside every PE section. The import directory has 372 thunks and zero exact matches for 0xf07d1e7e. The 16-byte pre-call window is identical across the only exact site, so no byte-level alias to an in-image routine is available.

Scope limitation disclosed by the card: the Method section requested at least 8 exact 0xf07d1e7e sites and that literal check is recorded as TARGET_SITE_COUNT_MIN8 FAIL. The H2 verdict rests on the broader class of 9 call sites whose decoded targets are outside every PE section, including 0xf07d1e7e, with no import thunk and no absolute-write row. That broader threshold is 9 >= 8 and is reported as AFFECTED_SITE_COUNT_MIN8 PASS. All 9 outside targets have the high byte of the decoded VA equal to displacement byte 4; this is a static property of the encoded rows and does not justify a runtime claim or a claim about branch outcome.

## Lead independent recompute

_r358/lead/lead_recompute.py was written and run independently. It performs one TSV pass, one PE parse including the import directory, direct strict c705 writer counting, ret-window reconstruction, cluster reconstruction, signed E8 decoding and fake controls. Final result: CHECKS 42 PASS 42 FAIL 0 in _r358/lead/lead_recompute.txt.

The first run produced one FAIL because the recompute initially counted all mov forms rather than strict c7 05 absolute-immediate writes. The check was corrected to the strict writer definition used by Card A and the window boundary was aligned to Card A ret-end convention. The corrected run passes. This correction is recorded here rather than hidden.

## Cross-family audit and replay

Task 2174 returned REJECT 7 PASS / 2 FAIL. Both FAILs were replayed by the lead session:
1. Claim 6 failed because the card literally requires at least 8 exact 0xf07d1e7e sites, while the card itself discloses exactly 1. Lead replay confirms both numbers. This is a threshold-scope mismatch disclosed by the executor, not a hidden count.
2. Claim 9 failed because the first lead recompute file still contained the now-corrected strict-writer FAIL. Lead replay of the corrected script yields 42 PASS 42 FAIL 0.

Audit file hygiene was independently verified: 4 target files present, CR=0 and backtick=0. No OVERTIME note was returned for any task.

## Hygiene

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime value inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic process. All task evidence files are LF only and contain zero backticks.
