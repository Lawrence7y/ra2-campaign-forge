# R311 Card A Summary

## VERDICT: H2

H1 = one static family with strict-body lifecycle evidence; H2 = multiple static families or none.
Basis: 1 lifecycle-linked, 15 other across 16 distinct enclosing function starts.

## Counts

- TSV rows: 1392706
- Direct call xrefs to 0x7d140b: 18
- Direct call xrefs to fake 0x7d140c: 0
- Distinct enclosing function starts: 16
- Lifecycle-linked: 1 ; Other: 15

## Hash checks

- _r281_lead/insn.tsv: PASS (actual 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e)
- ra2bench/gamemd.exe: PASS (actual 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- out/reverse/symbols.json: PASS (actual 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688)
- ALL_HASHES: PASS

## Complete xref table

| row_addr | bytes | enclosing_start | line |
| --- | --- | --- | --- |
| 0x7c9cce | e838770000 | 0x7c9cc2 | 1359230 |
| 0x7cb49d | e8695f0000 | 0x7cb49d | 1361663 |
| 0x7cb4aa | e85c5f0000 | 0x7cb4aa | 1361667 |
| 0x7cb915 | e8f15a0000 | 0x7cb911 | 1362143 |
| 0x7cd4a5 | e8613f0000 | 0x7cd460 | 1364778 |
| 0x7d168e | e878fdffff | 0x7d168e | 1370821 |
| 0x7d1697 | e86ffdffff | 0x7d1697 | 1370824 |
| 0x7d4881 | e885cbffff | 0x7d482c | 1375334 |
| 0x7d4a6e | e898c9ffff | 0x7d4a10 | 1375506 |
| 0x7d4bcf | e837c8ffff | 0x7d4bcf | 1375634 |
| 0x7d4bd8 | e82ec8ffff | 0x7d4bd8 | 1375637 |
| 0x7d52c3 | e843c1ffff | 0x7d52b8 | 1376240 |
| 0x7d5802 | e804bcffff | 0x7d57fe | 1376730 |
| 0x7d58f6 | e810bbffff | 0x7d58f0 | 1376834 |
| 0x7dc1ec | e81a52ffff | 0x7dc1c2 | 1386661 |
| 0x7dc1fd | e80952ffff | 0x7dc1c2 | 1386665 |
| 0x7dc223 | e8e351ffff | 0x7dc20e | 1386677 |
| 0x7dc22e | e8d851ffff | 0x7dc20e | 1386680 |

## Disputed xrefs

- 0x7c9cce bytes=e838770000 enclosing_start=0x7c9cc2
- 0x7cb49d bytes=e8695f0000 enclosing_start=0x7cb49d
- 0x7cb4aa bytes=e85c5f0000 enclosing_start=0x7cb4aa
- 0x7cb915 bytes=e8f15a0000 enclosing_start=0x7cb911

## Per-family strict body statistics

| enclosing_start | xref_rows | sentinel | call_7d1386 | call_7d13da | write_+0x50 | write_0x87cb20 | class | body_rows |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0x7c9cc2 | 0x7c9cce | 0 | 0 | 0 | 0 | 0 | other | 78 |
| 0x7cb49d | 0x7cb49d | 0 | 0 | 0 | 0 | 0 | other | 4 |
| 0x7cb4aa | 0x7cb4aa | 0 | 0 | 0 | 0 | 0 | other | 9 |
| 0x7cb911 | 0x7cb915 | 0 | 0 | 0 | 0 | 0 | other | 73 |
| 0x7cd460 | 0x7cd4a5 | 0 | 0 | 0 | 0 | 0 | other | 56 |
| 0x7d168e | 0x7d168e | 0 | 0 | 0 | 0 | 0 | other | 3 |
| 0x7d1697 | 0x7d1697 | 0 | 0 | 0 | 0 | 0 | other | 3 |
| 0x7d482c | 0x7d4881 | 0 | 0 | 0 | 1 | 1 | lifecycle-linked | 105 |
| 0x7d4a10 | 0x7d4a6e | 0 | 0 | 0 | 0 | 0 | other | 138 |
| 0x7d4bcf | 0x7d4bcf | 0 | 0 | 0 | 0 | 0 | other | 3 |
| 0x7d4bd8 | 0x7d4bd8 | 0 | 0 | 0 | 0 | 0 | other | 3 |
| 0x7d52b8 | 0x7d52c3 | 0 | 0 | 0 | 0 | 0 | other | 106 |
| 0x7d57fe | 0x7d5802 | 0 | 0 | 0 | 0 | 0 | other | 83 |
| 0x7d58f0 | 0x7d58f6 | 0 | 0 | 0 | 0 | 0 | other | 102 |
| 0x7dc1c2 | 0x7dc1ec,0x7dc1fd | 0 | 0 | 0 | 0 | 0 | other | 27 |
| 0x7dc20e | 0x7dc223,0x7dc22e | 0 | 0 | 0 | 0 | 0 | other | 35 |

## PE byte anchors

- 0x7c9cce file_off=0x3c9cce pe=e838770000 tsv=e838770000 MATCH
- 0x7cb49d file_off=0x3cb49d pe=e8695f0000 tsv=e8695f0000 MATCH
- 0x7cb4aa file_off=0x3cb4aa pe=e85c5f0000 tsv=e85c5f0000 MATCH
- 0x7cb915 file_off=0x3cb915 pe=e8f15a0000 tsv=e8f15a0000 MATCH

## Controls

- POSITIVE: PASS
- NEGATIVE: PASS

