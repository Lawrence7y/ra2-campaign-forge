R297AP AUDIT: independent edge and body census

Independently recompute, in one self contained Python script and one command, all decoded edge and body facts for the R297AP writer caller and dispatch pair questions. Do not rely on either executor result. No prose verdict is needed; emit only numbers and assertions.

Inputs: _r281_lead/insn.tsv streamed once, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Compute and print:
1. Counts of exact decoded E8 rel32 edges into 0x5bda40, 0x5bdf70, 0x692290, 0x6cfe20 and fake 0x5bda41, with source addresses for real targets.
2. Counts of decoded E8, E9, EB and 70 through 7F edges into 0x6d1770 and 0x6d17b1, with source address, bytes and mnemonic for every hit.
3. Ret bounded body starts and ends of every source found in steps 1 and 2 using the first-real-instruction convention.
4. PE byte anchors of 16 bytes at 0x5bda40, 0x5bdf70, 0x692290, 0x6d1779, 0x6d17ae and 0x6d17b1 via section aware mapping.
5. Assertions: fake target 0x5bda41 zero, positive control 0x692293 into 0x6cfe20 present, 0x6d1779 into 0x6d17b1 present, PE anchors nonempty, TSV row count and hashes match.
6. Hash your result.txt at the end.

Deliverables under _r297ap/audit/: audit_r297ap.py, audit_out.txt. All files LF, zero CR bytes, zero backticks. Do not change gates, invariants or prior round directories. Requested budget 80 turns; deliver as soon as the reproducible result exists.
