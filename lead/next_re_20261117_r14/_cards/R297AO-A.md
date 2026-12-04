R297AO CARD A: post-call vptr store targets and exact callers

One game-code question: three vtable slot zero literal stores occur after a call in bodies 0x5bda40, 0x5bdf70 and 0x692290, at 0x5bda68, 0x5be0b4 and 0x6922cb. Do these three stores write an object local vptr field or install a pointer into a shared global table, and do they share one exact caller chain?

Candidate H1: all three stores use a register base derived from a heap allocation or new style call in the same body, write through a small struct offset, and each enclosing writer body has at least one exact decoded E8 in-edge from a construction path, so they are object local vptr installs in one family. Candidate H2: at least one store writes through a global absolute address or a different structural form, or the three enclosing bodies have different caller patterns, so the inference of one object local construction family fails.

Distinguishing observation: one streaming pass that emits the raw bytes and ModRM decoded destination form of each of the three stores, the decoded instructions from the preceding call through the store with register changing instructions marked, and all exact decoded E8 in-edges into the three enclosing writer body starts.

Use ONE self contained Python 3 script and ONE command to output all evidence. Corpus: _r281_lead/insn.tsv streamed exactly once, 1392706 rows, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only. Do not start gamemd.exe. Do not enable capstone detail on the whole text section. Do not change gates, invariants or prior round directories.

Requirements:
1. Recompute three store rows by exact address and operand token; print address, bytes, mnemonic, operands, immediate value, destination form derived from raw ModRM, and ret bounded body start and end.
2. Print 16 decoded rows immediately before and 4 rows after each store. Mark rows that change the destination base register or load large constants into it. Identify the nearest preceding E8 call and whether its target is within the corpus.
3. Stream the TSV once to collect all exact decoded E8 rel32 edges whose target equals 0x5bda40, 0x5bdf70 or 0x692290, using instruction end plus signed rel32. Print source address, bytes, computed target, source ret bounded body start and end, and count per target.
4. PE read at most 256 bytes around each store and each E8 source; print exact hex. Fake store address 0x5bda69 must get no exact row and fake body target 0x5bda41 must get zero exact E8 edges; positive control 0x692293 to 0x6cfe20 must pass.
5. Print a verdict H1 or H2 with one line reason and a compact table of store address, destination form, base origin, nearest call, and exact E8 in-edge count.
6. Print sha256 of the TSV and PE, TSV row count, and sha256 of your own result.txt after writing it.

Deliverables under _r297ao/cardA/: evidence.py, result.txt, SUMMARY_A.md. All files LF, zero CR bytes, zero backticks. Requested budget 80 turns; deliver as soon as the reproducible result exists.
