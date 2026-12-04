# R308 Card B - field +0x10 writer attribution in the 0x20-byte object family

Static reverse-engineering executor on t628. Requested budget 80 turns; deliver early once reproducible. No gamemd.exe launch, no whole-text detail disassembly. Use one streaming pass over the decoded TSV plus bounded PE byte reads.

Question: for the 0x20-byte objects at 0x87bf50..0x87c1b0 published through 0xb78bc4, what writes target field +0x10, and do those writes share a single value pattern that would identify one concrete field meaning? Distinguishing observation: strict-body instruction rows with a memory destination based on a register that is demonstrably one of the object pointers, plus the source value and surrounding call context.

Hypotheses:
H1: a dominant writer pattern (same source register family, immediate or call-derived value) covers a majority of attributable +0x10 writes, supporting one field meaning.
H2: writes are heterogeneous or unattributable, so no single field meaning is supported statically.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, columns addr,bytes,mnemonic,operands.
PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols: out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Once-only evidence command: write /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r308/cardB/evidence.py that performs ONE streaming TSV pass and bounded PE reads, emitting all results in one run to result.txt in the same directory. Do not split into multiple point probes. Required output:
1. All three hashes and the TSV row count.
2. Every instruction row with a memory destination whose displacement is exactly 0x10 and whose base register is a plausible object pointer. Reconstruct strict bodies for candidate writes and classify each as attributable (base register loaded from 0xb78bc4 table, from 0x87bf50 + 0x20*k, or from a confirmed accessor result) versus unattributable.
3. For each attributable write print the address, bytes, source operand, previous five and next five instructions, and a value category: immediate, register moved from another field, or call-derived. Print a histogram of value categories and the count of attributable versus unattributable writes.
4. PE byte anchors: for up to 12 attributable writes print 24 hex bytes at the file offset computed from the PE section table, and confirm bytes against the TSV row.
5. Positive control: the known table publication loop at 0x7cb397 through 0x7cb3ab must be found with 20 iterations ending at 0x87c1d0. Negative control: a fake displacement 0x11 destination must not be included in the +0x10 histogram in the same pass.
6. Print result CR count and backtick count. Choose H1 or H2 strictly from output. All output files LF only, zero CR, zero backticks. Deliver evidence.py, result.txt, SUMMARY_B.md with verdict, per-write table, controls, hashes and actual turn count.
