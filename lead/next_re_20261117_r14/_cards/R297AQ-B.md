R297AQ CARD B: independent decoded enumeration into the dispatch thunk pair

One game-code question: the dispatch bodies at 0x6d1770 and 0x6d17b1 have no decoded E8 or E9 in-edges and one rel8 jne from 0x6d1779 into 0x6d17b1. Does a wider decoded enumeration, including register-indirect call cells where statically resolvable, reveal any caller that reaches either thunk, and does the same enumeration independently reproduce the cross-body jne verdict?

Candidate H1: a statically resolvable register-indirect call or a decoded direct edge from a different ret-bounded body enters either thunk, giving an external caller. Candidate H2: no such edge exists; the only decoded entry is the rel8 jne from 0x6d1779, so the thunk pair remains externally unreached in the static corpus.

Distinguishing observation: one streaming pass over the decoded corpus that emits every E8, E9, EB and 70 through 7F edge into either thunk, plus every FF call cell in the 64 instructions before each thunk with an attempted static resolution to the thunk addresses from nearby immediates and TSV operands.

Use ONE self contained Python 3 script and ONE command to output all evidence. Corpus: _r281_lead/insn.tsv streamed exactly once, 1392706 rows, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only. Do not start gamemd.exe. Do not enable capstone detail on the whole text section. Do not change gates, invariants or prior round directories. Do not write to the four invariant files.

Requirements:
1. Define body convention F as first decoded instruction after the previous ret with nops excluded from start selection, and convention N as first decoded row after the previous ret including nops. Print body starts and ends for 0x6d1770 and 0x6d17b1 under both conventions.
2. Stream TSV once and print every edge whose decoded target equals either body start, with source address, bytes, mnemonic, decoded target, source and target body under both conventions, and a cross-body flag.
3. In the 64 decoded instructions before each thunk start, print all FF call rows with bytes and operands, and list any nearby immediate operand equal to either thunk address. State clearly when a register-indirect cell cannot be statically resolved.
4. Print all operand token hits for 0x6d1770 and 0x6d17b1 separately and state which are token only. Positive control: 0x6d1779 bytes 7536 decodes to 0x6d17b1. Negative control: fake target 0x6d1771 has zero decoded edges and zero token hits.
5. PE read at most 256 bytes around 0x6d176e, 0x6d1770, 0x6d1779, 0x6d17ae, 0x6d17b0 and 0x6d17b1; print exact hex using section aware mapping.
6. Print verdict H1 or H2 per convention with one line reason and a compact table. Print sha256 of TSV and PE, TSV row count, and sha256 of your own result.txt after writing it. Include both positive and negative controls.

Deliverables under _r297aq/cardB/: evidence.py, result.txt, SUMMARY_B.md. All files LF, zero CR bytes, zero backticks. Requested budget 80 turns; deliver as soon as the reproducible result exists.
