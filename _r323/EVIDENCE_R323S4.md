# R323S4 evidence: direct-callee identity for 0x477be0 and caller/slot split for 0x66a9d6 and 0x66af05

## Research questions and hypotheses

Q1: does the missing 0x7e4e78 store in the strict ret-bounded body of 0x477be0 come from a direct callee, or is that strict body genuinely unpaired? Distinguishing observation: direct calls in the strict body and vtable stores in each direct callee's own ret-bounded body.
Q2: which call sites reach the common body 0x6691ce..0x66b8ee, and do the paired 0x7e4e78 and 0x7e4dd8 stores represent two phases of one object slot or two object slots? Distinguishing observation: caller object-base markers, the store destination base, the parent-slot offsets adjacent to the stores, and symbols.json class mapping.

## Cards and budgets

- Task 2005, card S323-R4-A, executor work/cn:hy4flash-free, requested 80 turns, reported 38 turns and 5.88 minutes, no OVERTIME. Deliverables: _r323/cardA4/evidence.py, result.txt, SUMMARY_A4.md. Verdict H2.
- Task 2006, card S323-R4-B, executor work/cn:hy4flash-free, requested 80 turns, reported 16 turns and 3.82 minutes, no OVERTIME. Deliverables: _r323/cardB4/evidence.py, result.txt, SUMMARY_B4.md. Verdict H2.
- Lead rule-D recomputation script _r323/lead/ruleD_recompute_s4.py and JSON _r323/lead/ruleD_recompute_s4.json passed 24 of 24 checks.

## Fixed anchors

- TSV SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, row count 1392706.
- PE SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- Symbols SHA256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- All ten reported PE anchors are 64 bytes and were independently re-read by the lead script.

## Q1 result, H2

- Strict body 0x477be0 bounded by preceding ret 0x477bd9 and ret 0x477c0e has zero direct call instructions and only the 0x7e4db8 store at 0x477bf8.
- The conditional branch at 0x477bfe reaches a second ret at 0x477c27; a call at 0x477c15 is on that branch tail, outside the strict body. Its direct target is 0x7c8e17.
- Controls 0x4779d9 and 0x477dab each have one direct call in their own strict bodies: 0x477a16 and 0x477de4, both to 0x7c8e17. Both write 0x7e4e78 inline at 0x477a5a and 0x477df3.
- The direct callee body 0x7c8e17..0x7c8e24 contains zero stores of 0x7e4db8 and zero stores of 0x7e4e78. PE rel32 decoding independently confirms all three call targets.
- Conclusion: the missing 0x7e4e78 in 0x477be0 is not supplied by a direct callee. The strict body remains genuinely unpaired under this static rule; no runtime identity claim is made.

## Q2 result, H2

- Two direct call sites reach the common body: 0x52d132 and 0x668f56, both targeting 0x6691e0. PE rel32 decoding independently confirms both targets.
- Caller 0x52d132 has ECX loaded from dword ptr [0x8871e0] at 0x52d12b and EAX pushed at 0x52d131. Caller 0x668f56 has ECX from EDI at 0x668f54 and ESI pushed at 0x668f53. The caller markers are syntactically distinct.
- Body entry at 0x6691ef loads EDI from dword ptr [esp + 0xd0], and 0x6691f6 copies ECX into ESI. The four target store rows all use destination base EBX; EBX is set from ESP at 0x66a9b5 and 0x66aee4. Thus the store destination base is not the caller this register or the pushed object-base argument.
- The first store pair is adjacent to parent-slot references lea EBP,[ESI + 0x6cc] at 0x66a9af and 0x66a9f9. The second pair is adjacent to lea EBP,[ESI + 0x734] at 0x66aede and 0x66af28.
- Symbols mapping: vtable 0x7e4e78 maps to ?$DynamicVectorClass@H with 7 vfuncs; vtable 0x7e4dd8 maps to ?$TypeList@H with 7 vfuncs; vtable 0x7e4db8 maps to ?$VectorClass@H with 7 vfuncs.
- Conclusion: at static symbol and operand level, the paired writes occupy two parent-slot offsets and map to two different symbol classes. This supports a two-object-slot reading rather than two phases of one slot. No runtime execution order or object identity beyond symbols mapping is claimed.

## Controls

- Positive: corpus hashes and row count match; all target rows and direct call target rows exist; body row count 2728; four stores present; two direct callers found; ten 64-byte PE anchors re-read.
- Negative: fake addresses 0x477be1 and 0x66a9d7 are absent from TSV; no 0x7e4e78 store in the strict body of 0x477be0; direct callee 0x7c8e17 has no vtable store; all six delivered files have zero CR bytes and zero backticks.
- No gamemd.exe launch, no whole-text detail disassembly, no dynamic observation, no gate or FACT_INDEX edit, no orphan forensic process.
