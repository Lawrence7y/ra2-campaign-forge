# S371 R371 Card A - Summary

## VERDICT: H2 (integer-only / value-forwarding consumer)

0x7c970c does not dereference its argument as a pointer to bytes. It reads the incoming dword once, stores it into a global vector, and returns it. The three pushed VAs are .text code addresses, not resource blobs. No vtable or object-model evidence is established.

## Function body

- Start VA: 0x007c970c (RVA 0x003c970c, file offset 0x003c970c, section .text)
- End: ret at 0x007c9789, end-exclusive 0x007c978a
- Instruction count: 37
- Sum of instruction sizes: 126 decimal = 0x7e
- Span: 126 decimal = 0x7e bytes

## Argument derivation (exact numbers)

- Argument enters at [esp+4]; push esi at 0x007c970c shifts it to [esp+8].
- Exactly one argument read: mov eax, dword ptr [esp + 8] at 0x007c9772.
- Derived registers: eax (arg:[esp+8]), esi (arg:[esp+8]) via mov esi,eax at 0x007c977f.
- Memory dereferences using eax/esi as base or index: 0 (zero).
- Call operands using eax/esi: 0 (zero).
- Store at 0x007c9776 is mov dword ptr [ecx], eax; ecx originates from the global vector end pointer at [0x00b78bbc] loaded at 0x007c9724, not from the argument.
- All five calls in the body are direct: 0x007cbec1, 0x007d107d, 0x007d0f45, 0x007d107d, 0x007cbeca. No indirect call, so H3 does not apply.

## Three live call sites (exact push immediates)

| Site VA | Push VA | Pushed immediate | Instruction bytes |
|---|---|---|---|
| 0x0077b8a8 | 0x0077b8a8 | 0x0077b8c0 | 68 c0 b8 77 00 |
| 0x0077c9a2 | 0x0077c9a2 | 0x0077c9c0 | 68 c0 c9 77 00 |
| 0x0077ceb2 | 0x0077ceb2 | 0x0077ced0 | 68 d0 ce 77 00 |

All three pushed values are code addresses in .text, not .rsrc byte blobs:
- 0x0077b8c0: jmp dword ptr [0x007e15d0]; IAT 0x007e15d0 resolves to ole32.dll OleUninitialize.
- 0x0077c9c0: mov eax, dword ptr [0x00b779b0] (global numeric array).
- 0x0077ced0: mov eax, dword ptr [0x00b76970] (global numeric array).

## Symbols crosscheck

- classes: 988
- Scalar hits for 0x007c970c, 0x007c978a, 0x0077b8c0, 0x0077c9c0, 0x0077ced0, 0x00b78bc0, 0x00b78bbc: 0 (all).
- vfunc membership for those VAs: 0.
- Whole-file dword-slot hits: 0x007c970c -> 0, 0x007c978a -> 0.
- No slot table with plausible code pointers is shown for either helper VA; the vtable/object-model claim is not supported.

## Fake controls

- Fake start 0x007c970d decodes first as call 0x7cbec1, while true start 0x007c970c decodes first as push esi. Boundary control PASS.
- Fake argument offset [ebp+0xc]: 0 derived dereference chains. PASS.
- Fake symbol name R371_FAKE_SYMBOL_NEVER_PRESENT_7C970C: 0 hits. PASS.
- Section-end / unmapped-RVA rejection: PASS.

## Sum invariants

I1 instruction count 37, size sum 126, span 126; I2 arg reads 1; I3 arg-derived memory dereferences 0; I4 arg-derived call operands 0; I5 call-site rows 3; I6 helper dword-slot hits sum 0; I7 fake-symbol hits 0; I8 vfunc members 0. All PASS.

## Input hashes

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Artifacts

- /home/t628/projects/ra2-campaign-forge/_r371/cardA/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r371/cardA/evidence.txt
- /home/t628/projects/ra2-campaign-forge/_r371/cardA/result.json
- /home/t628/projects/ra2-campaign-forge/_r371/cardA/SUMMARY_A.md

Actual harness turns: 14.
