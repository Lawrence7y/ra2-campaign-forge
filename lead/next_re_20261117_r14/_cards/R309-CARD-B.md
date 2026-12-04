# R309 Card B - 87c2a8 writer protocol and indirect call consumers

Static reverse-engineering executor on t628. Requested budget 80 turns. Deliver early once reproducible. No gamemd.exe launch, no whole-text detail disassembly. Use ONE streaming pass over the decoded TSV plus bounded PE byte reads.

Game-code question: how are entries of the 0x87c2a8 dword array installed and consumed? Is the writer at 0x7cda38 the only direct store into the array within a strict body, and is the reader set restricted to the three accessor sites 0x7cd9fc, 0x7cda04 and 0x7cda5c plus the walker at 0x7cd989? Distinguishing observation: a global one-pass census of strict-body stores with destination based on 0x87c2a8, and of every TSV operand referencing the array range, compared under one published predicate.

Hypotheses:
H1: the lazy-init path 0x7cd9f5 through 0x7cda53 is the only strict-body writer of array entries, and the array is consumed only through the indirect slots 0x7e11e4, 0x7e11e8, 0x7e11ec and 0x7e11f4 by the paired helpers.
H2: another strict-body writer exists in the array range, or the reader set includes sites outside the named four functions.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, columns addr,bytes,mnemonic,operands, hex addresses lowercase without leading zero.
PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols: out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Once-only evidence command: write /home/t628/projects/ra2-campaign-forge/_r309/cardB/evidence.py that performs ONE streaming TSV pass and bounded PE reads, emitting all results in one run to result.txt in that same directory. Do not split into multiple point probes. Required output:
1. All three hashes and the TSV row count.
2. Every TSV row whose operands reference 0x87c2a8 or any address in the inclusive range 0x87c2a8 to 0x87c368 stride 4, printed with address bytes mnemonic operands. Deduplicate and group by function using nearest preceding ret.
3. Under one explicit predicate, list all memory-writing mnemonics whose destination is based on 0x87c2a8 or on the indexed forms 0x87c2a8 plus eax times 4, or on the named slot addresses. Print each with its 24-byte PE anchor and compute its index when determinable.
4. Report the strict bodies of 0x7cd9f5, 0x7cda56 and 0x7cd989, including the exact indirect call rows at 0x7cda32, 0x7cda4d, 0x7cda63 and 0x7cd9bd. For each indirect slot, print all TSV rows referencing that slot address.
5. PE byte anchors with file offsets computed from the PE section table for 0x7cda38, 0x7cda4b, 0x7cda4d, 0x7cda5c, 0x7cda63 and 0x7cd98b. Mark BSS-only addresses whose file bytes cannot be read; do not fabricate bytes.
6. Positive control: the lazy-init allocation push 0x18 and call 0x7c9430 must be present in the 0x7cd9f5 body, and the secondary helper 0x7cda56 must contain one push of an array entry and one indirect call. Negative control: fake addresses 0x87c2a9 and 0x7e11e5 must produce zero operand-hit rows in the same pass.
7. Print result CR count and backtick count. Choose H1 or H2 strictly from output. All files LF only, zero CR, zero backticks. Deliver evidence.py, result.txt and SUMMARY_B.md with verdict, the writer/reader table, controls, hashes and actual turn count.
