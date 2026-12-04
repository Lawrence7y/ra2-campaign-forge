R297FN AUDIT - independent recomputation of helper classification facts

Independently recompute, in one self contained Python script and one command, all decoded edge and body facts for the R297FN helper classification questions. Do not rely on either executor result. No prose verdict is needed; emit only numbers and assertions.

Inputs: _r281_lead/insn.tsv streamed once, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

Compute and print:
1. Exact decoded E8 rel32 edges into 0x7cf7bd and 0x7c970c, with all source addresses and bytes.
2. Ret-bounded strict bodies under first-real-instruction convention at 0x7cf7bd and 0x7c970c, with start, end, instruction count and byte count.
3. Pattern counts inside each strict body: global writes with destinations, allocator-style call targets resolved from E8 bytes, vtable literal immediate stores of 0x7e195c, 0x7edfac and 0x7f108c, 0x5518 operand writes, and sub esp patterns.
4. Operand census of 0xb78bc0 and 0xb78bbc with total counts and ret-bounded body grouping anchored at 0x7c970c and 0x7cbec1.
5. PE byte anchors of 16 bytes at 0x7cf7bd, 0x7cf7e7, 0x7c970c, 0x7c9761, 0x7c976c, 0x7c9778, 0x7c97a9, 0x7c97c5, 0x7cbec1, 0x7cbeca and 0x7cf7be via section aware mapping.
6. Assertions: fake targets 0x7cf7be, 0xb78bc1 and 0xb78bbd zero on their respective censuses; positive control 0x7c978e into 0x7c970c present; positive controls 0x7c93f9, 0x7d0f88 and 0x7d108a into 0x7cf7bd present; TSV row count and PE and TSV hashes match; all PE anchors nonempty.
7. Hash your result.txt at the end.

Deliverables under _r297fn/audit/: audit_r297fn.py, audit_out.txt. All files LF, zero CR bytes, zero backticks. Do not change gates, invariants or prior round directories. Requested budget 80 turns; deliver as soon as the reproducible result exists.
