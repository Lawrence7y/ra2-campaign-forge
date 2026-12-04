R297AP CARD A: exact decoded callers into three vptr writer bodies

One game-code question: the three writer bodies starting at 0x5bda40, 0x5bdf70 and 0x692290 install literal vtable pointers 0x7e195c, 0x7edfac and 0x7f108c at object offset 0x5518. Are these writers reached from exact decoded E8 call sites in distinct caller contexts, or are some of the earlier reported edges token-only or same-body artifacts?

Candidate H1: each writer body has at least one exact decoded E8 rel32 in-edge from a different ret bounded body, and the caller bodies differ structurally, supporting distinct per-class construction or initialization paths. Candidate H2: one or more writer bodies has no exact decoded cross-body E8 in-edge, or all callers collapse into one same-body pattern, so the distinct-context inference fails.

Distinguishing observation: one streaming pass over the decoded corpus that computes every E8 rel32 target from instruction end plus signed displacement and emits all edges whose target equals one of the three body starts, with source ret bounded body, source bytes and surrounding decoded instructions.

Use ONE self contained Python 3 script and ONE command to output all evidence. Corpus: _r281_lead/insn.tsv streamed exactly once, 1392706 rows, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only. Do not start gamemd.exe. Do not enable capstone detail on the whole text section. Do not change gates, invariants or prior round directories.

Requirements:
1. Recompute ret bounded body starts and ends for 0x5bda40, 0x5bdf70, 0x692290, and for each exact decoded E8 caller source.
2. Stream the TSV once, compute every E8 rel32 target from instruction end plus signed displacement, and print all exact edges into the three body starts with source address, bytes, decoded target, source body start and end, and cross-body flag.
3. For each caller source print 8 decoded instructions before and 4 after, marking calls, stack setup, ECX or this pointer setup and returns.
4. PE read at most 256 bytes around each E8 source; print exact hex. Fake target 0x5bda41 must get zero exact edges; positive control 0x692293 to 0x6cfe20 must pass.
5. Print verdict H1 or H2 with one line reason and a compact table of target, edge count, caller sources and body classification.
6. Print sha256 of TSV and PE, TSV row count, and sha256 of your own result.txt after writing it.

Deliverables under _r297ap/cardA/: evidence.py, result.txt, SUMMARY_A.md. All files LF, zero CR bytes, zero backticks. Requested budget 80 turns; deliver as soon as the reproducible result exists.
