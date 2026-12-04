# R308 Card A - callers and callees of the object-to-array accessors

Static reverse-engineering executor on t628. Requested budget 80 turns; deliver early once reproducible. No gamemd.exe launch, no whole-text detail disassembly. Use one streaming pass over the decoded TSV plus bounded PE byte reads.

Question: which functions call the four object-to-array accessor wrappers at 0x7cb416, 0x7cb428, 0x7cb44b and 0x7cb47a, and do those callers obtain their argument from the published 0xb78bc4 table, from the object VA range 0x87bf50..0x87c1b0, or from an unrelated index source? Distinguishing observation: exact call-site rows whose operand is 0x7cb416, 0x7cb428, 0x7cb44b or 0x7cb47a in the TSV, followed by the strict caller body (nearest preceding ret through the call, capped at 200 instructions), showing where the pushed argument comes from.

Hypotheses:
H1: at least one caller obtains the argument by dereferencing the 0xb78bc4 table or from the 0x87bf50..0x87c1b0 object VA range, establishing a static data-flow link from the object table to the 0x87c2a8 companion array.
H2: all callers use a constant, a stack parameter or an unrelated global index, so no static data-flow link is present.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, columns addr,bytes,mnemonic,operands.
PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols: out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Once-only evidence command: write /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r308/cardA/evidence.py that performs ONE streaming TSV pass and bounded PE reads, emitting all results in one run to result.txt in the same directory. Do not split into multiple point probes. Required output:
1. All three hashes and the TSV row count.
2. Every call-site row whose operands contain 0x7cb416, 0x7cb428, 0x7cb44b or 0x7cb47a as a direct call target. Deduplicate call addresses; print each with the instruction row.
3. For each distinct caller body, print the strict body from nearest preceding ret through the call, capped at 200 instructions, and identify the argument source: b78bc4 dereference, object VA in 0x87bf50..0x87c1b0, stack parameter, constant, or other global. Print a histogram by source category.
4. PE byte anchors: for up to 12 representative call-site rows print 24 hex bytes at the file offset computed from the PE section table, and confirm the E8 relative-call bytes and target against the TSV row.
5. Positive control: the four wrapper bodies themselves must be reconstructible and must contain the direct call to 0x7cd9f5 or 0x7cda56 as known. Negative control: a fake wrapper address 0x7cb417 must produce zero direct call rows in the same pass.
6. Print result CR count and backtick count. Choose H1 or H2 strictly from output. All output files LF only, zero CR, zero backticks. Deliver evidence.py, result.txt, SUMMARY_A.md with verdict, per-caller table, controls, hashes and actual turn count.
