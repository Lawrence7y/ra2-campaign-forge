R297AP CARD B: dispatch pair cross-body edge census under both conventions

One game-code question: the dispatch bodies 0x6d1770 and 0x6d17b1 have zero exact decoded rel32 E8 and E9 in-edges, while 0x6d1779 has a rel8 jne to 0x6d17b1 crossing the ret at 0x6d17ae under the first-real-instruction body convention. Does any decoded edge from a different ret bounded body enter either body under either body convention, and does the alternate nop-inclusive convention change the verdict?

Candidate H1: under at least one convention there is a decoded cross-body edge into either body start, so real cross-body reachability exists. Candidate H2: every decoded incoming edge is same body or a convention artifact, so the two thunks are only internally reached.

Distinguishing observation: one streaming pass that enumerates every decoded E8, E9, EB and 70 through 7F edge into the two starts under both body conventions, plus fall through adjacency and token-only mentions.

Use ONE self contained Python 3 script and ONE command to output all evidence. Corpus: _r281_lead/insn.tsv streamed exactly once, 1392706 rows, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only. Do not start gamemd.exe. Do not enable capstone detail on the whole text section. Do not change gates, invariants or prior round directories.

Requirements:
1. Define body convention F as first decoded instruction after previous ret with nops excluded from start selection, and convention N as first row after previous ret including nops. Print body starts and ends for 0x6d1770 and 0x6d17b1 under both conventions.
2. Stream TSV once, compute decoded targets for E8 rel32, E9 rel32, EB rel8 and 70 through 7F rel8 using instruction end plus signed displacement. Print every edge whose target equals either body start with source address, bytes, mnemonic, decoded target, source and target body under both conventions, and cross-body flag.
3. Print fall through predecessors into each body start by address adjacency, suppress predecessors ending in ret, E9 or EB, and print suppression reason.
4. Print all operand token hits for 0x6d1770 and 0x6d17b1 separately and state which are token only. Positive control: 0x6d1779 bytes 7536 decodes to 0x6d17b1. Negative control: fake target 0x6d1771 has zero decoded edges and zero token hits.
5. PE read at most 256 bytes around 0x6d176e, 0x6d1779, 0x6d17a8, 0x6d17b1 and 0x6d17ae; print exact hex.
6. Print verdict H1 or H2 per convention with one line reason and a compact table. Print sha256 of TSV and PE, row count, and sha256 of your own result.txt after writing it.

Deliverables under _r297ap/cardB/: evidence.py, result.txt, SUMMARY_B.md. All files LF, zero CR bytes, zero backticks. Requested budget 80 turns; deliver as soon as the reproducible result exists.
