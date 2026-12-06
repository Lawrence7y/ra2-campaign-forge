# S394 R394 Card B - SUMMARY

- Artifact: ra2bench/gamemd.exe, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- Full .text disasm_lite instructions: 1125407; operand-mention hits: 38
- Raw dword census: 0xb78a80=38 (control 38), 0xb78b80=21 (control 21)
- Verdict: **H1** - cmp eax,[0xb78b80] at 0x7d95bf and cmp ecx,[0xb78b80] at 0x7d94c4 read the global limit; jae at 0x7d95c9/0x7d94d0 guards the table slot access; and static WRITE sites to 0xb78b80 exist in the text, satisfying all three H1 predicates.
- WRITE sites to 0xb78b80: 3
- Invariants: FAIL (see evidence.txt) (all PASS except byte16_0x7d94c4 MISMATCH (card literal corrupt))
- Actual harness turns used: 13
