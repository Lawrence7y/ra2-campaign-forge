# R309 Card A - 87c2a8 lifecycle and the four reserved slots

Static reverse-engineering executor on t628. Requested budget 80 turns. Deliver early once reproducible. No gamemd.exe launch, no whole-text detail disassembly. Use ONE streaming pass over the decoded TSV plus bounded PE byte reads.

Game-code question: is the 48-entry dword array at 0x87c2a8 a dispatch table of callback entries, and what static role do the four slots 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec play? Distinguishing observation: the strict body of the walker at 0x7cd989 skips exactly these four dwords inside the loop and pushes exactly the same four dwords to the same indirect callee after the loop; if that pairing holds under one predicate, the four have a Reserved-Handle role distinct from the other 44 entries.

Hypotheses:
H1: the four excluded addresses are exactly 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec, and the post-loop pushes are exactly those four dwords to the same indirect callee loaded at 0x7cd98b, so the array is a mixed table with four reserved slots.
H2: the exclusion set and the post-loop push set differ, or the callees differ, so the four-write pairing is not established.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, columns addr,bytes,mnemonic,operands, hex addresses lowercase without leading zero.
PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols: out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Once-only evidence command: write /home/t628/projects/ra2-campaign-forge/_r309/cardA/evidence.py that performs ONE streaming TSV pass and bounded PE reads, emitting all results in one run to result.txt in that same directory. Do not split into multiple point probes. Required output:
1. All three hashes and the TSV row count.
2. The complete strict body of 0x7cd989 from its entry through its ret, by nearest preceding and following ret boundaries.
3. A global one-pass census of all TSV rows whose operands contain any of 0x87c2a8, 0x87c2ac, 0x87c2cc, 0x87c2dc or 0x87c2ec, with all matching rows printed and a per-address histogram.
4. Under one explicit exclusion predicate, list the four comparisons inside the loop and the four post-loop push rows. Compare the two address sets and print a match boolean. State the index of each slot relative to base 0x87c2a8 with stride 4.
5. All references to the globals 0x7e11e4, 0x7e11e8, 0x7e11ec and 0x7e11f4 found in the TSV, printed in full.
6. PE byte anchors with file offsets computed from the PE section table for 0x7cd98b, 0x7cd99c, 0x7cd9bc, 0x7cd9d2, 0x7cda4d, 0x7cda63, and the four data dwords at 0x87c2ac, 0x87c2cc, 0x87c2dc, 0x87c2ec. Mark BSS-only addresses whose file bytes cannot be read; do not fabricate bytes.
7. Positive control: the main loop comparison to 0x87c368 must be present and the stride add must be 4. Negative control: a fake slot 0x87c2ad must produce zero operand-hit rows in the same pass.
8. Print result CR count and backtick count. Choose H1 or H2 strictly from output. All files LF only, zero CR, zero backticks. Deliver evidence.py, result.txt and SUMMARY_A.md with verdict, the four-slot table, controls, hashes and actual turn count.
