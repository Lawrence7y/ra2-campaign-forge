# R310 Audit - independent check of both questions

Auditor: family hy4, model work/cn:hy4flash-free (HY4 Flash Free). Static only, no game launch.
Requested budget: 80 turns. Actual turns used: 9.
All files LF only, zero CR, zero backticks.

## Corpus controls

| corpus | sha256 | status |
|---|---|---|
| insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | match |
| gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | match |
| symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | match |

TSV rows = 1392706 (expected 1392706). PE image base = 0x00400000.

## Q1 answer (helpers 0x7cd960 and 0x7cd989)

Verdict: H1. Direct call xrefs: 0x7cd960 has 1 (from 0x007d1387); 0x7cd989 has 1 (from 0x007d13da); 0x7d1386 has 1; 0x7d13da has 0; 0x7d13f8 has 2; 0x7d140b has 18; negative fake 0x7d1387 has 0.
Strict body 0x7d1386 has 29 rows through 0x007d13d5 and calls 0x7cd960 at 0x7d1387; it writes and pushes sentinel 0x87c7a8. Strict body 0x7d13da has 8 rows through 0x007d13f7 and calls 0x7cd989 at 0x7d13da; it reads and clears the same sentinel. The shared sentinel establishes one lifecycle wrapper chain.
Agreement with cardA/SUMMARY_A.md (verdict H1): AGREE.

## Q2 answer (reserved dwords of the 0x87c2a8 array)

Verdict: H2. Bounded LE dwords: 0x87c2ac=0x00b78238, 0x87c2cc=0x00b78268, 0x87c2dc=0x00b78280, 0x87c2ec=0x00b78250. Second table base is 0x0087cb20. None of the four values equals the base or lies in base+0x00..base+0x7f.
Operand token hits: base 0x87cb20 = 3 rows; slot address rows = 12 total; slot value rows = 0 total. Strict body 0x7d13f8 has 4 rows and 0x7d140b has 38 rows. The 0x7d13fc instruction writes 0x87cb20 into field +0x50, while the reserved dwords hold unrelated 0x00b78xxx pointers.
Agreement with cardB/SUMMARY_B.md (verdict H2): AGREE.

## Row-level comparison and controls

Specific differing rows between auditor and cards: 1.
- DIFF xref target 0x007d140b: auditor=18 cardA=14
- CardA 0x7d140b list omits four real direct call rows present in TSV: 0x007c9cce, 0x007cb49d, 0x007cb4aa, 0x007cb915. Auditor xref count 18, cardA xref count 14. This does not change the Q1 verdict.
PE byte anchors checked: 0x007cd87a, 0x007d1386, 0x007d13da, 0x007d13fc, 0x007d1403. Strict-body PE byte cross-check: 79 of 79 rows matched.

## Artifacts

- audit.py: single streaming TSV pass plus bounded PE reads; emits both outputs.
- audit_out.txt: full raw evidence in 11 sections.
- AUDIT.md: this file.

