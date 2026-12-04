R298 AUDIT - independent recomputation of 0x7ca090 and 0x7cbe1c body facts

Independently recompute, in one self contained Python script and one command, all decoded edge and body facts for the R298 static questions. Do not rely on either executor result. No prose verdict is needed; emit only numbers and assertions.

Inputs: _r281_lead/insn.tsv streamed once, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

Compute and print:
1. Exact decoded E8 rel32 edges into 0x7ca090 and 0x7cbe1c, with all source addresses and bytes. Fake targets 0x7ca091 and 0x7cbe1d included as negative controls.
2. Ret-bounded strict bodies under first-real-instruction convention at 0x7ca090 and 0x7cbe1c, with start, end, instruction count and byte count. Also emit the strict body at 0x7c970c with the same fields for comparison.
3. Pattern counts inside each strict body: global writes with destinations, global reads, E8 direct call targets decoded from bytes, indirect calls through IAT slots, rep movsd or rep movsb or explicit copy loops, vtable literal immediate stores of 0x7e195c, 0x7edfac and 0x7f108c, 0x5518 operand writes, and sub esp patterns.
4. Operand census of 0xb78bc0 and 0xb78bbc with total counts and ret-bounded body grouping anchored at 0x7c970c, 0x7c979c, 0x7cbe1c and 0x7cbec1. Fake globals 0xb78bc1 and 0xb78bbd counted as negative controls.
5. PE byte anchors of 16 bytes at 0x7ca090, 0x7cfad6, 0x7cbe1c, 0x7c970c, 0x7c979c and at the first ret of 0x7cbe1c, via section aware mapping. Print each anchor as the raw hex byte string.
6. Assertions: fake targets and fake globals zero on their respective censuses; positive control E8 at 0x7cfad6 decodes to 0x7ca090; positive control that 0x7cbe1c body contains at least one operand reference to each of 0xb78bc0 and 0xb78bbc; TSV row count and PE and TSV hashes match; all PE anchors nonempty.
7. Hash your result.txt at the end.

Deliverables under _r298/audit/: audit_r298.py, audit_out.txt. All files LF, zero CR bytes, zero backticks. Do not change gates, invariants or prior round directories. Requested budget 80 turns; deliver as soon as the reproducible result exists.
