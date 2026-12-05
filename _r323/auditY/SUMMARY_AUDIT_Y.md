R323Y Independent Audit Summary
===============================

Requested budget: 80 turns. Actual turns: unavailable tool-call turns through evidence generation; framework turn count unavailable to the script.
No gamemd.exe launch. No whole-text detail disassembly. Static TSV rows and bounded PE reads only.

Hashes and row count
- Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS
- Corpus rows: 1392706 PASS
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS
- PE image base from header: 0x00400000

Card A verdict
- Executor verdict: H1. Independent verdict: H1. Audit classification: AGREE.
- Boundaries recomputed: 0x477db0 preceding ret 0x00477da8	c20400	ret	4 first ret 0x00477e0a	c20800	ret	8; 0x477be0 preceding ret 0x00477bd9	c20400	ret	4 first ret 0x00477c0e	c20800	ret	8
- Strict body rows: 0x477db0 32, 0x477be0 22. Memory writes: 0x477db0 11, 0x477be0 6.
- Immediate sets: 0x477db0 0x0 0x1 0x7e4db8 0x7e4e78 0xa None; 0x477be0 0x1 0x7e4db8 None.
- Destination base sets: 0x477db0 esi; 0x477be0 esi.
- Displacement and width forms: 0x477db0 esi|0|dword esi|12|byte esi|13|byte esi|16|dword esi|20|dword esi|4|dword esi|8|dword; 0x477be0 esi|0|dword esi|12|byte esi|13|byte esi|4|dword esi|8|dword.
- Thus the two strict bodies differ in field-write family: 0x477db0 adds immediate 0x0 at disp 4, 13, 16; 0x1 at disp 13; 0xa at disp 20; and immediate 0x7e4e78 at disp 0. 0x477be0 has only 0x1 at disp 12 and 0x7e4db8 at disp 0 among immediate writes.

Card B verdict
- Executor verdict: H1. Independent verdict: H3. Audit classification: DISAGREE.
- Exact store rows: 0x66714a 0x0066714a	899ee8130000	mov	dword ptr [esi + 0x13e8], ebx; 0x667157 0x00667157	89aeec130000	mov	dword ptr [esi + 0x13ec], ebp
- Store 0x0066714a source ebx: nearest prior write in 64-row window none; nearest prior write in whole body 0x00665663	33db	xor	ebx, ebx origin REGISTER_FLOW_UNRESOLVED.
- Store 0x00667157 source ebp: nearest prior write in 64-row window none; nearest prior write in whole body 0x006664e3	bd0000f03f	mov	ebp, 0x3ff00000 origin IMMEDIATE_UNRESOLVED.
- Parent body search 0x665647..0x667a26: esi+0x13e8 operands 1 with writes 1 and reads 0; esi+0x13ec operands 1 with writes 1 and reads 0.
- Classification basis: the two stores are explicit writes to the same esi base at tail displacements 0x13e8 and 0x13ec; no read of either displacement was emitted, and no fresh heap call return or vtable-like immediate source write was emitted. The nearest whole-body source-write classes were REGISTER_FLOW_UNRESOLVED and IMMEDIATE_UNRESOLVED.

PE anchors
- 0x00477db0 RVA 0x00077db0 section .text file offset 0x00077db0 dword0 0x0424448b.
- 0x00477be0 RVA 0x00077be0 section .text file offset 0x00077be0 dword0 0x0424448b.
- 0x0066714a RVA 0x0026714a section .text file offset 0x0026714a dword0 0x13e89e89.
- 0x00667157 RVA 0x00267157 section .text file offset 0x00267157 dword0 0x13ecae89.

Controls
- Positive: exact rows exist for both entries and both scalar stores; store bytes match 899ee8130000 and 89aeec130000.
- Negative: fake entries 0x477db1 and 0x477be1 have zero exact rows; fake stores 0x66714b and 0x667158 have zero exact rows; fake displacements 0x13e9 and 0x13ed have zero exact esi memory operands; fake immediate 0x7effff has zero stores in the two strict bodies.
- Output hygiene: audit.py CR 0 backtick 0; result.txt plus summary CR 0 backtick 0.
