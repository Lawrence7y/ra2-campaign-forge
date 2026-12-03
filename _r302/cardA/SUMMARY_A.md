# R302 Card A verdict

Verdict: H2.

- 007cf76c cmp eax,0x3f8 (3df8030000) -> 007cf771 jbe -> 007cf778 store a384c58700: guarded setter.
- 007d0f9a cmp esi,[0x87c584] (3b3584c58700) -> 007d0fa0 ja: max-value comparator, not a bounded setter.
- Function at 007d0f45 has no store to [0x87c584] and no cmp/test against immediate 0x3f8 before first ret 007d107c.
- Card address note: 007cf768 and 007d0f45 are function entries; the only observable store is 007cf778.

PE cited/matched/mismatched: 18/18/0; controls: 5/5 PASS.

Files: result.txt, evidence.py, SUMMARY_A.md in _r302/cardA/.
