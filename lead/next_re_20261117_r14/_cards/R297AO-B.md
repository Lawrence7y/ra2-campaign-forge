R297AO CARD B: full edge classification into the dispatch pair

One game-code question: the dispatch bodies 0x6d1770 and 0x6d17b1 have zero exact decoded rel32 E8 and E9 in-edges, but 0x6d1779 has a rel8 jne to 0x6d17b1 across a ret boundary. Are both bodies reachable only by internal flow, or is there a real cross body entry when body boundaries are defined consistently?

Candidate H1: under both the first real instruction convention and the nop inclusive convention, at least one decoded edge from a different ret bounded body enters either dispatch body. Candidate H2: every decoded incoming edge is same body or a convention artifact, and token mentions do not count as edges.

Distinguishing observation: one streaming pass that enumerates every decoded E8, E9, EB and 70 through 7F edge plus fall through into the two body starts, under both body conventions, with exact source and target body identifiers.

Use ONE self contained Python 3 script and ONE command to output all evidence. Corpus: _r281_lead/insn.tsv streamed exactly once, 1392706 rows, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only. Do not start gamemd.exe. Do not enable capstone detail on the whole text section. Do not change gates, invariants or prior round directories.

Requirements:
1. Define two body conventions. Convention F: body starts at the first decoded instruction after the previous ret, nops excluded from start selection. Convention N: body starts at the first row after the previous ret including nops. Print body start and end for 0x6d1770 and 0x6d17b1 under both conventions.
2. Stream the TSV once and compute decoded targets for E8 rel32, E9 rel32, EB rel8 and 70 through 7F rel8 using instruction end plus signed displacement. Print every edge whose target equals either body start, with source address, bytes, mnemonic, decoded target, source body and target body under both conventions, and a cross body flag.
3. Print fall through predecessors into each body start by address adjacency, and suppress any predecessor ending in ret, E9 or EB. Print the suppression reason.
4. Print all operand token hits for 0x6d1770 and 0x6d17b1 separately and state which are token only, not decoded edges. Positive control: 0x6d1779 bytes 7536 decodes to 0x6d17b1. Negative control: fake target 0x6d1771 has zero decoded edges and zero token hits.
5. PE read at most 256 bytes around 0x6d176e, 0x6d1779, 0x6d17b1 and 0x6d17ae; print exact hex.
6. Print a verdict H1 or H2 per convention with one line reason and a compact table of edge source, target, convention, same body and decoded kind. Print sha256 of TSV and PE, row count, and sha256 of your own result.txt after writing it.

Deliverables under _r297ao/cardB/: evidence.py, result.txt, SUMMARY_B.md. All files LF, zero CR bytes, zero backticks. Requested budget 80 turns; deliver as soon as the reproducible result exists.
