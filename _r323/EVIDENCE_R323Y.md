# R323Y evidence: strict constructor field families and scalar tail stores

## Lead question

Question A: do the strict ret-bounded bodies of constructors 0x477db0 and 0x477be0 initialize different field families although they share one ESI base? The distinguishing observation is the set of immediate values written to memory and the set of displacement forms in each strict body.

Question B: are the scalar stores 0x66714a [esi+0x13e8], ebx and 0x667157 [esi+0x13ec], ebp intra-object tail fields rather than separate-object vtable writes? The distinguishing observation is whether their destination base is ESI, whether their destinations carry a vtable-like immediate, and whether any source write is a fresh heap or stack object.

## Verdicts

- Card A executor: H1. Auditor: AGREE. Lead independent recomputation: AGREE. The two bodies differ in field-write family.
- Card B executor: H1. Auditor: H3 DISAGREE on source provenance. Lead: destination-side H1 is independently reproduced, but source-register provenance remains unresolved. Final lead classification: destination H1, provenance H3. No runtime execution-order or object-identity claim.

## Body comparison

Strict boundaries, preceding ret to first ret at or after entry:
- Body 0x477db0: preceding ret 0x477da8 bytes c20400, first ret 0x477e0a bytes c20800. Strict rows 32, memory writes 11, base register esi in every write.
- Body 0x477be0: preceding ret 0x477bd9 bytes c20400, first ret 0x477c0e bytes c20800. Strict rows 22, memory writes 6, base register esi in every write.
- Immediate write set for 0x477db0: 0x7e4db8 at [esi], 0x7e4e78 at [esi], 0xa at [esi+0x14]. Byte writes at [esi+0xc] and [esi+0xd] use 1 and 0 as register-sourced byte values in decoded rows.
- Immediate write set for 0x477be0: 0x7e4db8 at [esi] only. Byte writes at [esi+0xc] and [esi+0xd] use registers 1 and dl in decoded rows.
- Displacement and width forms: 0x477db0 has [esi] dword, [esi+4] dword, [esi+8] dword, [esi+0xc] byte, [esi+0xd] byte, [esi+0x10] dword, [esi+0x14] dword. Body 0x477be0 has the first five forms but lacks [esi+0x10] and [esi+0x14].
- The key distinguishing rows are 0x477df3 c706784e7e00 mov dword ptr [esi], 0x7e4e78; 0x477df9 c746140a000000 mov dword ptr [esi+0x14], 0xa; and 0x477e00 c7461000000000 mov dword ptr [esi+0x10], 0. No corresponding rows exist in the strict body of 0x477be0.
- PE anchors: 0x477db0 file offset 0x77db0 first dword 0x0424448b; 0x477be0 file offset 0x77be0 first dword 0x0424448b; 0x477df3 file offset 0x77df3 first dword 0x4e7806c7; 0x477bf8 file offset 0x77bf8 first dword 0x4db806c7. Vtable VA 0x7e4db8 file offset 0x3e4db8 first dword 0x00478630; VA 0x7e4e78 file offset 0x3e4e78 first dword 0x00477b10.

## Scalar tail stores

- Exact rows: 0x66714a bytes 899ee8130000 mov dword ptr [esi+0x13e8], ebx; 0x667157 bytes 89aeec130000 mov dword ptr [esi+0x13ec], ebp.
- Both are inside strict parent body 0x665647..0x667a26 (1628 decoded rows).
- Strict-body memory operand counts: [esi+0x13e8] one operand, one write, zero reads; [esi+0x13ec] one operand, one write, zero reads.
- Neither destination carries a vtable-like immediate; both source operands are registers. Lead independent check: zero rows in the parent body for these two displacements contain a 0x7e-prefixed immediate.
- Source provenance is unresolved under the emitted window rule. Card B found no write to ebx or ebp in the printed 64-row windows. Auditor and lead found nearest whole-body prior writes: 0x665663 bytes 33db xor ebx, ebx, and 0x6664e3 bytes bd0000f03f mov ebp, 0x3ff00000. These are a zero idiom and a floating-point constant, not fresh heap or stack object pointers.
- PE anchors: 0x66714a RVA and file offset 0x26714a first dword 0x13e89e89; 0x667157 RVA and file offset 0x267157 first dword 0x13ecae89.

## Free HY4 accounting and controls

- Executor task 2028 requested 80 turns, framework 16 turns, 3.65 min, verdict H1, no OVERTIME.
- Executor task 2029 requested 80 turns, framework 18 turns, 1.93 min, verdict H1, no OVERTIME.
- Auditor task 2030 requested 80 turns, framework 22 turns, 4.05 min, Card A AGREE and Card B DISAGREE, no OVERTIME.
- Lead rule-D independent recomputation: _r323/lead/ruleD_recompute_y.py and .json, 33/33 PASS. Two lead expectation errors were corrected against emitted bytes: the write filter must require a sized pointer destination, and PE anchors compare the first four bytes against the opcode prefix only.
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Fake entries 0x477db1 and 0x477be1, fake stores 0x66714b and 0x667158, fake displacements 0x13e9 and 0x13ed, and fake immediate 0x7effff all yielded zero exact hits.
- All nine subagent output files are LF only with zero CR and zero backtick bytes. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit, no orphan forensic process.
