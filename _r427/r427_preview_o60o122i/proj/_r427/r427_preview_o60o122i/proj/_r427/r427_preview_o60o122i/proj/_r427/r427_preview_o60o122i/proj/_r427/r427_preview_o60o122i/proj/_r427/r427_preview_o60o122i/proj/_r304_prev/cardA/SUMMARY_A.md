# R304 Card A Summary

Verdict: H2

Reason: Predecessor 0x7cf767 falls through into 0x7cf768 and zero direct setter calls are confirmed, but none of the three comparator windows contains the shared 0x3f8 bound check required by H1.

Setter predecessor: 0x7cf767 is confirmed; fall-through into 0x7cf768 is confirmed.
Direct calls to 0x7cf768: 0. Direct calls to fake target 0x7cf769: 0. Direct calls to fake target 0x7d0f46: 0.
Parent function 0x7cf77f first ret: 007cf79b. Direct calls into 0x7cf77f-0x7cf84f: 7.

Comparator guard table:

| Enclosing entry | Call address | IMM_3F8 count | CMP_TEST_87C584 count | IMM_3F8 signatures |
|---|---|---:|---:|---|
| 0x007c9745 | 0x007c9745 | 0 | 0 | NONE |
| 0x007daaba | 0x007daaba | 0 | 0 | NONE |
| 0x007daae2 | 0x007daae2 | 0 | 0 | NONE |

Positive controls: 0x7cf76c actual 3df8030000 expected 3df8030000 PASS; 0x7d0f9a actual 3b3584c58700 expected 3b3584c58700 PASS.
Negative controls: fake target 0x7cf769 0 direct calls; fake target 0x7d0f46 0 direct calls.

Inputs: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
Evidence file: result.txt sha256 f38636bc4dac84d1a1292b97b68fd3183d3c7177b98c7b56038f81a5cec60d69.
