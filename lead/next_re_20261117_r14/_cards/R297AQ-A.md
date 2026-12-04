R297AQ CARD A: upstream call chain of the two external vptr writer callers

One game-code question: exact decoded E8 calls into the vptr writer bodies at 0x5bda40 and 0x5bdf70 come from caller instructions 0x40d195 and 0x67e870. Do those two caller sites lie in allocation or owning-object construction paths, or are they only generic helper calls with no allocator, no this pointer setup and no nearby vptr writes?

Candidate H1: at least one caller body has a direct allocator or new style call, or derives ECX/ESI/EDI from an allocation result and writes one of the three vtable literals 0x7e195c, 0x7edfac or 0x7f108c nearby, supporting an owning-object construction path. Candidate H2: both caller bodies are generic setup or load helpers without allocator calls, without a local vptr write and without a distinguishable owning-object construction frame, so the construction-root inference fails.

Distinguishing observation: one streaming pass over the decoded corpus that emits all direct E8 edges into the two caller bodies, their ret-bounded body boundaries, allocator-like import thunk targets, stack and this pointer setup, and all immediate vtable literal writes inside those bodies.

Use ONE self contained Python 3 script and ONE command to output all evidence. Corpus: _r281_lead/insn.tsv streamed exactly once, 1392706 rows, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only. Do not start gamemd.exe. Do not enable capstone detail on the whole text section. Do not change gates, invariants or prior round directories. Do not write to the four invariant files.

Requirements:
1. Compute ret-bounded body starts and ends for 0x40d195 and 0x67e870 under the first-real-instruction convention used in R297AP, and print 12 decoded instructions before and 8 after each caller site with calls, stack setup, ECX or this setup and returns marked.
2. Print all exact decoded E8 rel32 in-edges into each caller body start, with source addresses, bytes, target and source body boundary. Also print decoded E8 or E9 edges out of each caller body and mark any target that is an import thunk or named allocator symbol from out/reverse/symbols.json if available.
3. Scan each caller body for immediate stores of 0x7e195c, 0x7edfac and 0x7f108c, for operand mentions, and for register-base writes at offset 0x5518. Print every hit and state zero if none.
4. PE read at most 256 bytes around 0x40d190, 0x40d195, 0x67e86b, 0x67e870 and the first E8 call target in each body; print exact hex. Use section aware mapping only.
5. Print verdict H1 or H2 for each caller body with one line reason and a compact table of body, incoming edges, allocator-like calls, this setup and vptr writes.
6. Include positive control that E8 at 0x40d195 decodes to 0x5bda40 and E8 at 0x67e870 decodes to 0x5bdf70. Include negative control fake target 0x5bda41 has zero decoded E8 edges. Print sha256 of TSV and PE, TSV row count, and sha256 of your own result.txt after writing it.

Deliverables under _r297aq/cardA/: evidence.py, result.txt, SUMMARY_A.md. All files LF, zero CR bytes, zero backticks. Requested budget 80 turns; deliver as soon as the reproducible result exists.
