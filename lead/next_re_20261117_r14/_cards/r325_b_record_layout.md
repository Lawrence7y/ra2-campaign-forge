# R325 Card B static PE record-layout cross-check for global record slots

Task ID: r325_b_record_layout
Role: executor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Question Q2: does the static PE layout support the interpretation that globals 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4 are four fields of one 12-byte record plus a separate count, rather than four unrelated global scalars? Decide between H1 (shared contiguous 16-byte record with one count field) and H2 (layout alone cannot establish a shared record).

Required binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Required corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv with expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows. Stream the corpus once and read only bounded PE header and anchor windows.

PE task: parse DOS and PE32 headers, enumerate section names and virtual addresses, map VA 0x87cb90 through 0x87cba7 to file offsets, and print a 64-byte hex dump from 0x87cb90 plus the first six little-endian dwords. Check the file offset computed from section mapping against the prior claimed 0x47cb90 and preserve any mismatch rather than silently normalizing. Print the four target dwords and their byte offsets.

Corpus task: in one streaming pass, collect every exact-token reference to the four target globals and every decoded mov, lea or arithmetic instruction that uses any of them. For each reference report address, bytes, mnemonic, operands, and the nearest preceding and following decoded ret addresses. Determine whether every exact reference lies inside the same ret-bounded owner set reported in R324, and whether any reference uses a displacement such as plus 4, plus 8 or plus 12 relative to a base register established from 0x87cb98 or 0x87cb9c. Report all such displacement uses with bytes.

Control requirements: include one command that computes both hashes, corpus row count, PE section table, mapped file offsets, 64-byte anchor, exact-reference census and positive and negative controls. Positive control: the four target dword values must be 3, 7, 120 and 10 in little-endian at their mapped offsets. Negative control: dwords at 0x87cb98 minus 0x100, 0x87cb9c minus 0x100, 0x87cba0 minus 0x100 and 0x87cba4 minus 0x100 must be reported but must not be substituted for the targets. Fake-token guard: exact operand tokens 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3 and 0x87cba5 must have zero direct references.

Deliverables in /home/t628/projects/ra2-campaign-forge/_r325/b/: evidence.py, result.txt and SUMMARY_B.md. The script must be self-contained, deterministic, bounded-memory, and write all three outputs. The summary must state Q2 verdict, PE mapping, hex dump, dword values, exact-reference census, owner-set consistency, displacement-use evidence and control results. Do not infer runtime values. Do not edit gate files, FACT_INDEX, four-piece files or historical artifacts. Do not launch gamemd.exe. All output files must be LF-only and contain zero backtick characters. Finish with one final verification command checking file existence, sha256, line counts, CR count and backtick count, then report the task id, framework turns used and elapsed minutes.
