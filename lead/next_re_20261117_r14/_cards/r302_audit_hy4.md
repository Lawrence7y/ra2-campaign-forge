# R302 Audit: independent recomputation of installer and COL claims

## Question
Do the R302 Card A and Card B summaries make claims that survive independent recomputation from the raw PE, symbols.json and decoded TSV?

## Work
Run one Python script that outputs all evidence in one result.txt under _r302/audit/. Do not start gamemd.exe. Do not use capstone detail mode over the whole text segment. Use bounded PE seeks and one TSV streaming pass. Do not run more than 80 turns.

## Required evidence
1. Assert sha256 hashes of PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and row count 1392706.
2. Independently verify the six Card A addresses 0x00410174, 0x0041017B, 0x004101C2, 0x004101C9, 0x005BE9BD and 0x006CFE3C: each TSV row address, bytes, mnemonic and operands. Verify that the bytes encode an immediate store of either vptr 0x007E1FB4 or 0x007E1FBC.
3. Independently recover all ret-bounded bodies from those six addresses using the same backward and forward rules as Card A. Check instruction counts, byte counts and first ret form. Report disagreements with Card A.
4. Independently count, in one TSV pass, operand-token mentions, immediate stores and decoded E8 or E9 rel32 edges for each of the four COL VAs 0x007FAFC0, 0x007FB160, 0x00804F10 and 0x00808180. Check plus-one and fake-COL negative controls.
5. Read symbols.json records for all four COLs and for the four RTTI class identities. Check class names, type descriptors, vtable VAs and COL VAs. Verify whether any COL store shares a ret-bounded body with a vptr store.
6. List every discrepancy between your numbers and the two summaries. Assign each as PASS, FAIL or UNVERIFIABLE. State an overall verdict: CONFIRMED, PARTIAL or REFUTED. Give exact numbers for every check, no prose-only conclusions.
7. Self-test: result.txt must be LF only, contain zero CR, zero backticks and a final sha256 of all preceding bytes.

## Deliverable
Write _r302/audit/AUDIT_SUMMARY.md with the overall verdict, all numbers, all discrepancies and an explicit actual turn count. No dynamic claim and no whole-text detail disassembly.
