# R297AL Audit - global 0xb0cc1c and index table 0xb0cb78

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible verdict exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX, CR invariants, four-piece files or executor outputs.

Audit two executor claims from _r297al/cardA/result.txt and _r297al/cardB/result.txt using one Python script that independently streams the same TSV and seeks the same PE. Write _r297al/audit/evidence.py and _r297al/audit/result.txt. Then write SUMMARY_AUD.md with PASS or FAIL per numbered assertion and a final CONFIRMED or REFUTED verdict.

Independent assertions to verify:
1. TSV hash 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and PE hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
2. Global 0xb0cc1c has exactly 6 operand-token rows: 1 direct write at 0x6d0081 and 5 direct reads at 0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b, 0x6d17b8, zero other classes.
3. PE bytes at 0x6d0081 are a31cccb000 and the ret-bounded body containing 0x6d0081 is 0x6cfe20 through 0x6d024d with 394 TSV rows.
4. Exact decoded E8 and E9 sources into 0x6cfe20 are exactly one at 0x692293, and into 0x6d0081 are zero. The operand-token jmp from 0x6d00ba to 0x6d0081 is not a direct E8 or E9 edge.
5. Table 0xb0cb78 has 21 operand-token rows: 1 index-store at 0x6cfd20, 14 index-loads, 6 address-materializations including lea, zero other.
6. Exact decoded E8 sources are 2 into 0x6cfd20, 0 into 0x6cfd30, 6 into 0x6cfd40, 0 into 6cfd60. Print the exact site lists.
7. PE bytes at 0x6cfd20 are 89148d78cbb000, at 0x6cfd30 are 8b048d78cbb000, at 0x6cfd28 are four nop bytes, and fake token 0xb0cb79 has zero rows.
8. Executor verdicts are internally consistent: Card A H1 for unique 0xb0cc1c write and Card B H2 because the H1 condition of exactly two tiny accessor bodies was false, while the semantic index-store count remains one.

Use a single streaming pass over the TSV and bounded PE seeks. Controls: fake 0xb0cc1d count 0, fake 0xb0cb79 count 0, result CR 0 and backtick 0. Final files: _r297al/audit/evidence.py, _r297al/audit/result.txt, _r297al/audit/SUMMARY_AUD.md, LF only, zero CR, zero backticks. Print requested-versus-actual turn count if available.