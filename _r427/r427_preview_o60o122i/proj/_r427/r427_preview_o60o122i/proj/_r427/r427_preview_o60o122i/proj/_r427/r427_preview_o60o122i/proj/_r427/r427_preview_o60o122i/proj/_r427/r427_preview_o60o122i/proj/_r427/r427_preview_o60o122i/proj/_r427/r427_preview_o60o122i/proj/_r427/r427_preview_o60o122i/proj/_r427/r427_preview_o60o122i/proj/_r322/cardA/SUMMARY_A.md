# R322 Card A Summary

Status: complete
Verdict: H1

Deliverables:
- _r322/cardA/evidence.py
- _r322/cardA/result.txt
- _r322/cardA/SUMMARY_A.md

Corpus anchors:
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, physical rows 1392706.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Key evidence:
- 0x595cf4 stores 0x7ed94c: c74424184cd97e00 mov dword ptr [esp + 0x18], 0x7ed94c.
- 0x595ce0 calls 0x5ad9f0 at 0x595cef before the 0x140 allocation call at 0x595d11.
- 0x595ce0 cap rows = 160; first-ret strict body is longer, so cap_hit=True. Outbound direct calls inside the cap: 0x5ad9f0, 0x7c8e17, 0x7c8e17, 0x7c8e17, 0x7c8b3d.
- 0x5ad9f0 strict body = 18 instructions, 0x5ad9f0 through ret 8 at 0x5ada1e. Base vptr row: 0x5ada08 c7062cd97e00 mov dword ptr [esi], 0x7ed92c. Conditional branches: je 0x5ada34 and je 0x5ada21. No direct call to 0x7c8e17 exists in 0x5ad9f0.
- Exact token census: 0x7ed94c has 1 hit; 0x7ed92c has 4 hits; fake 0x7ed94d and 0x7ed92d have 0 hits.
- Direct xrefs: 0x595ce0 has 1 caller (0x596274); 0x5ad9f0 has 1 caller (0x595cef); 0x596274 has 0 E8/E9 references; 0x7c8e17 has 2832 direct calls.
- Caller body is ret-bounded and cap-reported from 0x59609e through 0x5962ff, 160 rows, cap_hit=True. It contains read and write references to 0xabe154 and 0xabe150, including the call site 0x596274.
- symbols.json maps 0x7ed94c uniquely to ?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@ with base ?$VectorClass@PAU_WIN32_FIND_DATAA@@; maps 0x7ed92c uniquely to ?$VectorClass@PAU_WIN32_FIND_DATAA@@. Each vtable has exactly one matching class.

Explicit controls:
- POS-A1 True: 0x7ed94c store exists at 0x595cf4.
- POS-A2 True: 0x7ed92c store exists in 0x5ad9f0 body.
- POS-A3 True: symbol-class mapping matches derived and base classes.
- NEG-A1 True: zero direct HeapAlloc IAT calls in the 0x595ce0 body (cap rows and the full 245-row first-ret body both checked; zero hits).
- NEG-A2 True: fake addresses 0x7ed94d and 0x7ed92d have zero exact-token hits.

Interpretation:
The observed static chain is consistent with H1. 0x595ce0 installs derived vptr 0x7ed94c, delegates base construction to 0x5ad9f0, which installs base vptr 0x7ed92c, then allocates 0x140 bytes via 0x7c8e17. The sole direct caller 0x596274 is inside a routine that reads and writes global instance pointers 0xabe154 and 0xabe150. H2 is not supported by the collected discriminating evidence.

Reproduce:
python3 /home/t628/projects/ra2-campaign-forge/_r322/cardA/evidence.py

Turn accounting:
Requested budget 80 turns. Actual main-session tool calls used for this task: 29. This is not an exact subagent internal turn count.
