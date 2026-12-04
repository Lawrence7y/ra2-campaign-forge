R297AO AUDIT: independent token and edge census

Independently recompute, in one self contained Python script and one command, all token and decoded edge facts for the R297AO post-call vptr stores and dispatch pair. Do not rely on either executor result. No prose verdict is needed; emit only numbers and assertions.

Inputs: _r281_lead/insn.tsv streamed once, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Compute and print:
1. Counts of exact operand token matches for vtable literals 0x7e195c, 0x7edfac, 0x7f108c and for addresses 0x5bda68, 0x5be0b4, 0x6922cb, 0x6d1770, 0x6d17b1, plus fake 0x7e195d and fake 0x6d1771.
2. Decoded E8 rel32 edge counts into 0x5bda40, 0x5bdf70, 0x692290, 0x6cfe20 and fake 0x5bda41, with source addresses for real targets.
3. Decoded edge counts for E8, E9, EB and 70 through 7F into 0x6d1770 and 0x6d17b1, with source address and bytes for every hit.
4. PE byte anchors of 16 bytes at 0x5bda68, 0x5be0b4, 0x6922cb, 0x6d1779 and 0x6d17ae via section aware mapping.
5. Assertions: fake targets zero, positive control 0x692293 into 0x6cfe20 present, 0x6d1779 into 0x6d17b1 present, PE anchors nonempty.
6. Hash your result.txt at the end.

Deliverables under _r297ao/audit/: audit_r297ao.py, audit_out.txt. All files LF, zero CR bytes, zero backticks. Do not change gates, invariants or prior round directories.
