R297AL Card B SUMMARY - index table 0xb0cb78 accessor census

VERDICT: H2

Basis, taken only from _r297al/cardB/result.txt:
The table is not accessed by exactly the two tiny accessor bodies. The one-pass census found 21 operand-token rows spanning the two accessors, the 0x6cfd40 checker, the 0x6cfd60 scaling body, and numerous additional non-trivial bodies at 0x6d05c3, 0x6d0680, 0x6d0a20, 0x6d0fd0, 0x6d1200, 0x6d14f0, 0x6d1660, 0x6d1770 and 0x6d17b1. Under the mandated literal write rule there are 5 flagged rows, all of form mov reg, 0xb0cb78, which the added register-disposition section shows are address materializations with no in-body store through the destination register. Under the added semantic classification there is exactly one direct table store, at 0x6cfd20, and no extra stores outside the canonical set. So H2 is selected on additional non-trivial bodies and on the literal-rule write rows, not on a claim of a second semantic writer. Caller evidence itself is complete and non-contradictory.

EXACT COUNTS
Source TSV rows 1392706, malformed 0, result text rows 155 including footer.
Operand-token rows for 0xb0cb78: 21.
Card-rule write rows (mov with trailing comma 0xb0cb78): 5.
Semantic STORE_direct 1, LOAD_direct 14, ADDR_materialize 6, OTHER 0.
Stores outside canonical accessors: 0.
Fake-token rows for 0xb0cb79: 0, so fake census differs from real.
Decoded E8 in-edges: 0x6cfd20 has 2, 0x6cfd30 has 0, 0x6cfd40 has 6, 0x6cfd60 has 0.
Decoded E9 in-edges to any of the four targets: 0.
Operand-token endpoint hits: 2, 0, 6, 0 respectively, exactly equal to the decoded sets; token_not_decoded and decoded_not_token are empty for all four targets.
Direct writer-side callers of 0x6cfd20: 0x674693, 0x6746ef, both in ret-bounded body 0x674650..0x67471b with 68 rows and no reference to 0xb0c1c0, 0xb0cc1c or 0x6d1770.
Direct reader-side callers of 0x6cfd30: none; complete empty enumeration.
Direct callers of 0x6cfd40: 0x6d088a in body 0x6d0680..0x6d09b3 with 229 rows, and 0x6d1470, 0x6d1487, 0x6d149e, 0x6d14b5, 0x6d14cc in body 0x6d1200..0x6d14ef with 201 rows; all seven listed special-reference flags are true for 0xb0c1c0 and 0xb0cc1c and false for 0x6d1770.
Direct callers of 0x6cfd60: none.

BODIES AND BYTE ANCHORS
0x6cfd20 write accessor: 2 rows, 8 bytes, mov dword ptr [ecx*4 + 0xb0cb78], edx then ret; raw bytes at 0x6cfd20 = 89148d78cbb000, matches expected.
0x6cfd30 read accessor: 2 rows, 8 bytes, mov eax, dword ptr [ecx*4 + 0xb0cb78] then ret; raw bytes at 0x6cfd30 = 8b048d78cbb000, matches expected.
0x6cfd40 checker: 9 rows, 28 bytes, end 0x6cfd5b, references 0xb0c1c0.
0x6cfd60 scaling: 25 rows, 71 bytes, end 0x6cfda6.
Every decoded call site PE byte sequence matches its TSV bytes.

CONTROLS
Positive anchor at 0x6d0081 raw = a31cccb000, matches expected.
Negative control at 0x6cfd28 raw = 90909090, matches expected.
Fake token 0xb0cb79 count 0 versus real count 21, differs as required.
Result text CR count 0, backtick count 0.

HASHES
insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, matches card.
gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches card.
evidence.py sha256 2ad7c43e64d1c9fa4ac693d4982c83354e62fd9cb508de4bd25f743cfeac8cdd, 317 lines, 11638 bytes.
result.txt sha256 eee91aae68d329fb54394c54702b9a79a883beb4849701449dfc0bdfb48a634c, 155 lines, 10192 bytes.

TURN COUNT
Requested 80 turns, actual approximately 18 agent tool-call turns including the final evidence run and this summary write. No gamemd.exe launch, no whole-.text detail disassembly, and no gate, FACT_INDEX, CR invariant or four-piece file was edited.
