# R361 evidence summary

Question 1: does a different concrete Blitter-derived class in symbols.json realize the common MSVC RTTI layout with col_va at vtable-8 and type_descriptor_va at vtable-4?
Question 2: at the call targets reached from the R360 global producer and consumer chain, what is the static role of 0x00b76988 and what do the callees 0x7c978a and 0x7b46f0 do?

Distinguishing observations: exact 40-byte PE windows and dword offsets, exact operand token counts, PE byte agreement for every instruction row in the three slices, and negative controls with zero counts.

## Task 2185, card A, verdict H2

- Chosen class: ?$BlitPlainXlat@E, kind V, col_va 0x007FEFB8, type_descriptor_va 0x0081ED28, vtable_va 0x007E5B70, five vfuncs 0x00499CE0, 0x004913F0, 0x00491460, 0x00491430, 0x00491490.
- 40-byte PE window from vtable-16 through vtable+23 is in .rdata at file offsets 0x003E5B60 through 0x003E5B87. Hex: 301549000015490060154900B8EF7F00E09C4900F0134900601449003014490090144900C8F47F00.
- Dword recompute: vt-8=0x00491560, vt-4=0x007FEFB8, which equals col_va, but type_descriptor_va 0x0081ED28 is absent at every tested offset -16, -12, -8, -4, 0, +4. All five vfunc words match at vt+0..+16.
- Exact operand xref counts: vtable_va 1, vtable_va-8 0, vtable_va-4 0, each unique vfunc 0, comparison target vtable_va+24 58, fake vtable key 0. The single vtable_va row is at 0x48ec14, bytes c700705b7e00, mov dword ptr [eax], 0x7e5b70.
- Conventional layout is not confirmed for this class; H2 shifted or partial is selected. No runtime claim is made.

## Task 2186, card B, verdict H1

- Consumer at 0x77c960 reads 0x00b76980 as a signed count with test and jle, reads 0x00b76988 into eax, addresses elements with lea ecx, [eax + esi*4], calls 0x7b46f0 per element, loops with jl 0x77c96c, and writes zero back to 0x00b76980 before returning.
- Callee at 0x7b46f0 copies ecx to esi, reads eax, dword ptr [esi], conditionally calls 0x7c8b3d, writes dword ptr [esi], 0 and returns. This is consistent with the element address passed in ecx being a dword slot, not a scalar handle.
- Callee at 0x7c978a only passes stack arguments, calls 0x7c970c and performs neg/sbb/neg/dec normalization before returning; it does not access 0x00b76980, 0x00b76984 or 0x00b76988.
- Exact operand token counts: 0x00b76980 114, 0x00b76984 16, 0x00b76988 38, 0x7c978a 336, 0x7b46f0 910. Fake global 0x00b7697c and fake call target 0x7c978b both have zero counts. All 93 emitted slice rows have PE byte agreement and lie in .text.
- H1 is selected: 0x00b76988 is used as a dword element array base with a four-byte stride, not as a scalar handle. No runtime claim is made.

## Lead independent recompute

_r361/lead/lead_recompute.txt reports CHECKS 52 PASS 52 FAIL 0, covering input hashes, symbols fields, PE section and window bytes, dword offsets, exact token xrefs, the ten key instruction rows from both callee and consumer slices, card verdicts and artifact hygiene.

## Hygiene

No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate edit, no FACT_INDEX edit, no orphan forensic processes.
