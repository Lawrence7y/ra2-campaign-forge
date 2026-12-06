# R360 evidence summary

Question 1: does the Blitter vtable in symbols.json use the common MSVC layout where vtable-8 is the COL and vtable-4 is the type descriptor?
Question 2: what are the static roles of 0x00b76980, 0x00b76984 and 0x00b76988 in the R359 shared window and its consumer function?

Distinguishing observations: the exact 40-byte PE window around the vtable, symbol-field match offsets, exact operand xrefs, and the full instruction slice around 0x77c930-0x77c9d0 with PE byte agreement.

## Task 2181, card A, verdict H2

- symbols.json record: name=Blitter, kind=V, col_va=0x007FF4C8, type_descriptor_va=0x0081EFF8, vtable_va=0x007E5B88, vfunc_count=5, vfuncs=0x00499CC0,0x004C9150,0x004C9150,0x004C9150,0x004C9150.
- 40-byte PE window: vtable-16 through vtable+23 is in .rdata at file offsets 0x003E5B78 through 0x003E5B9B. Hex: 601449003014490090144900C8F47F00C09C490050914C0050914C0050914C0050914C00F8F47F00.
- Independent dword recompute: vtable-8=0x00491490, vtable-4=0x007FF4C8, vtable+0=0x00499CC0, vtable+4 through +16 are four copies of 0x004C9150, vtable+20=0x007FF4F8.
- The common -8 COL and -4 type descriptor layout is false because vtable-8 is 0x00491490, not the symbols col_va 0x007FF4C8, and vtable-4 is 0x007FF4C8, not the symbols type_descriptor_va 0x0081EFF8. The function-word block matches exactly, so H2 shifted-or-partial is selected.
- Exact operand xref counts: zero for vtable-8 and vtable-4, zero for all five vfunc addresses, 58 for vtable_va, 52 for the fake vtable+24. No runtime claim is made.

## Task 2182, card B, verdict H1

- Producer at 0x77c940-0x77c95c: xor eax,eax; push 0x77c960; write zeros to 0x00b76980, 0x00b76984 and 0x00b76988; call 0x7c978a; pop ecx; ret.
- Consumer at 0x77c960-0x77c99d: read 0x00b76980 into eax; test eax,eax; jle 0x77c983; read 0x00b76988 into eax; lea ecx,[eax+esi*4]; call 0x7b46f0; read 0x00b76980; inc esi; cmp esi,eax; jl 0x77c96c; read 0x00b76988 into ecx; write zero to 0x00b76980; push ecx; call 0x7c8b3d; ret.
- Exact operand rows in the slices: four for 0x00b76980, one for 0x00b76984, three for 0x00b76988. Five call rows, four ret rows, one scaled lea, one immediate-zero write to 0x00b76980. All 41 rows in slice A and 17 rows in slice B are emitted with PE byte agreement controls.

## Recheck and audit

- Lead recompute: _r360/lead/lead_recompute.txt has CHECKS 30 PASS 30 FAIL 0 and CHECKS 7 PASS 7 FAIL 0, covering input hashes, file hygiene, symbol record reproduction, card verdicts, audit claim tally, PE dword recompute, TSV row completeness, global xref counts, scaled lea and zero write.
- Cross-family audit 2183 (deepseek) returned REJECT with 8 PASS and 1 FAIL. The only failed claim asserted a wrong col_va 0x0080EDC8 in the audit card. The symbols.json record and card A both hold 0x007FF4C8. Lead replay confirmed the card and PE bytes.

## Hygiene

No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate edit, no FACT_INDEX edit, no orphan forensic processes at closeout.
