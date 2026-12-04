# R297AM Audit - global read bodies and vtable writer families

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible verdict exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX, CR invariants, four-piece files or executor outputs.

Audit two executor claims from _r297am/cardA/result.txt and _r297am/cardB/result.txt using one Python script that independently streams the same TSV and seeks the same PE. Write _r297am/audit/evidence.py and _r297am/audit/result.txt. Then write SUMMARY_AUD.md with PASS or FAIL per numbered assertion and a final CONFIRMED or REFUTED verdict.

Independent assertions to verify:
1. TSV hash 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and PE hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
2. Global 0xb0cc1c has exactly six operand-token rows: one write at 0x6d0081 and five reads at 0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b and 0x6d17b8. Each read body contains at least one 0xb0cb78 and one 0xb0c1c0 token by the lead precheck; verify by streaming TSV only.
3. The read-body starts are 0x6d0680, 0x6d0fd0, 0x6d1200, 0x6d1770 and 0x6d17b1. Exact decoded E8 sources into 0x6d0fd0 are exactly one at 0x6d3a3e. Exact decoded E8 and E9 sources into 0x6d1770, 0x6d17b1 and the other three body starts are zero. Print all decoded hits.
4. Raw dword 0x6d1770 has exactly three PE hits 0x7e195c, 0x7edfac and 0x7f108c; raw dword 0x6d0a20 has exactly three hits 0x7e19a4, 0x7edff4 and 0x7f10d4. The TSV token count for 0x6d1770 and 0x6d0a20 is zero, so those slots are PE-only evidence rather than TSV tokens.
5. The seven immediate stores of the three vtable slot zero values are at 0x40d1bc and 0x40d29b and 0x5bda68 and 0x5be0b4 for 0x7e195c, at 0x5be9cd and 0x6cfe6e for 0x7edfac, and at 0x6922cb for 0x7f108c. All use a 0x5518 object offset except 0x6cfe6e, which uses a zero offset through edi. Their ret-bounded bodies are distinct for the three families, and all seven body starts have zero exact decoded E8 and E9 in-edges by the lead precheck.
6. PE bytes at 0x6d177b are a28bccb000, at 0x6d17b8 are 8b0dbccb000, at 0x6d0782 are 8b0d1cccb000, at 0x6d0081 are a31cccb000, and fake targets 0x6d1771 and 0x6d0a21 have zero exact decoded E8 and E9 in-edges.
7. Executor verdicts are internally consistent with the assertions above. If a lead precheck label is contradicted by the independent stream, mark FAIL with exact differing numbers; do not silently adopt the lead number.

Use a single streaming pass over the TSV and bounded PE seeks. Controls: fake tokens 0xb0cc1d, 0x7e195d, 0x7edfad, 0x7f108d each zero; result CR zero and backtick zero. Final files: _r297am/audit/evidence.py, _r297am/audit/result.txt, _r297am/audit/SUMMARY_AUD.md, LF only, zero CR, zero backticks. Print requested-versus-actual turn count if available.
