# R325U Static Main Attack Evidence

Round: R323 (R325U sub-round), date 2026-12-05.
Question A: for seven zero-taken target-return paths in the 0x7c91d0 window, can reachability be tied to a concrete cmp/test predicate with a register or memory data source, or are all paths pure structural fall-through?
Question B: do eight zero-indirect vtables with LE32 stores in 0x5c0000 through 0x5c2000 have any static write anchor outside that range?

## Verdicts
A: H1, path 0x7c9232 to 0x7c9258 contains test edi,3 at 0x7c923c feeding jne 0x7c9242, dec ecx at 0x7c9235 feeding je 0x7c92c6, and shr ecx,2 at 0x7c9246 feeding jne 0x7c92b7.
B: H1, six of eight vtables have exact operand-token hits outside the range with 160 genuine static stores writing the vtable address as final immediate source of a mov.

## Card A exact path evidence (executor 1986)
- Window 0x7c91d0 through 0x7c92d0 decodes to 112 rows by Capstone. Three rets at 0x7c9229, 0x7c9258, 0x7c92cd, all byte c3.
- Seven hop counts all match: 17, 11, 8, 11, 10, 6, 4.
- Path jcc totals: 4, 2, 1, 2, 2, 1, 0. Aggregate jcc=12.
- Path flag-setting totals: 6, 3, 2, 4, 3, 1, 0. Aggregate flag=19.
- Concrete predicate under executor rule cmp/test with register or memory operand before jcc: exactly path 1 (0x7c9232 to 0x7c9258).
- Structurally forced paths with no outgoing edge leaving the printed chain: paths 3 and 7.
- 21 of 21 PE anchors read 16 bytes each; VA minus 0x400000 equals file offset for .text.
- Controls: three rets are c3, fake source 0x7c91d1 not in source list, all seven starts decode.

## Card B exact token evidence (executor 1987)
- Eight vtable exact-token totals: 0x7e1afc 54, 0x7e1b04 45, 0x7e4e78 26, 0x7ea5f4 32, 0x7ee184 3, 0x7ee258 2, 0x7ee370 3, 0x7ee390 7.
- Inside/outside split: 1/53, 1/44, 2/24, 1/31, 3/0, 2/0, 1/2, 1/6. Total 172 hits, 160 outside, 12 inside.
- All 160 outside hits classify as genuine mov final-immediate writes to memory or register; representative sites 0x40dfe9, 0x40dffd, 0x477a5a, 0x4f1c16, 0x5256f8.
- Each of eight vtables has zero raw-rel32 E8 or E9 in-edges; negative control 0x7eafd has zero hits and zero in-edges.
- 168 PE anchors printed; all .text hit addresses satisfy VA minus base equals file offset; all TSV byte prefixes match raw PE bytes.
- symbols.json has exactly one class match per vtable, with class names and vfunc counts in result.txt.

## Provenance and rule-D independent recomputation
- Free HY4 executor task 1986, card A, work/cn:hy4flash-free, 80 requested, 9 turns, 2.22 min, no OVERTIME.
- Free HY4 executor task 1987, card B, work/cn:hy4flash-free, 80 requested, 15 turns, 10.95 min, OVERTIME recorded as 10.95 min against 8 min budget.
- Lead script _r325u/lead_verify.py uses Capstone decode of PE bytes for card A and independent TSV token census plus Capstone byte verification for card B.
- Lead recomputation matched all key card A digits: rows 112, jcc 12, flag 19, concrete predicate paths 1, structurally forced paths 2, all seven hop counts.
- Lead recomputation matched all card B per-vtable hit totals and confirmed verdict H1; fake address 0x7eafd zero.
- Executor controls 4/4 PASS card A; card B negative control zero hits and zero edges, PE prefixes match, hashes match.
- All artifacts LF only, CR 0, backtick 0.
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- Card A artifact sha256: evidence.py 8a8b645315798d34b54799b2033459275dacc36c097abc36f72b7371da44cfce;
  result.txt c9c5ee0313db31386ca65b1b976a2cbf43d38d75ac135639925c6775a64052b6;
  SUMMARY_A.md a2a78f49945104a0321bb4015689e6d6bdacbc3ecd51146e4685d6c294bc1566.
- Card B artifact sha256: evidence.py 28420dbc0e660551047740653586f2bce4f86dbfe0ad4c47fa90afd674e6402a;
  result.txt 45d61be6dad87d1c15c098370c131c860cbd71718d8d8e2d3ddca2464a763639;
  SUMMARY_B.md 19bee457148bbdbb41b168baa158258e18acea907f3b08c22085d73a16222093.

## Scope limits
Static decoded-byte and operand-token evidence only. No gamemd.exe launch, no runtime execution, no object identity, no dynamic field semantics, no whole-text detail disassembly, no gate or FACT_INDEX edit. F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent. The 86.19 historical value is untouched.
