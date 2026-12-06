# R297AI Static Binary Evidence - boolean flag thunks and shared vtable class family

## Questions and discriminators

Q1: are 0x723ea0 and 0x723eb0 independent event handlers, or thin wrappers that differ only by the boolean written at object offset 0x2d and then share one tail call through vtable slot +0x48? H1 requires distinct callees or unrelated field writes. H2 requires three-instruction tail stubs, one write to [ecx+0x2d] with 1 and 0 respectively, loading [ecx] and jumping through [eax+0x48], with no direct calls in either body. The distinguishing observation is the raw bytes, decoded instructions and exact decoded E8/E9 in-edge census for both thunks.

Q2: do vtables 0x7e195c, 0x7edfac and 0x7f108c form a common class family for the 0x2d flag? H1 requires unrelated slot values or unrelated write sites. H2 requires all three tables to share slot 0 equal to 0x6d1770 and slot +0x48 equal to 0x6d0a20, while byte +0x2d is written by a bounded set of non-stack base-register stores and the two thin thunks. The distinguishing observation is the PE table bytes, TSV operand census, raw dword sites and the exact +0x2d store census.

## Provenance and controls

Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows and zero duplicate addresses. Image base 0x400000. Positive decode control: bytes e8f1600000 at 0x40100a decode to call 0x407100. Negative PE control: byte at 0x6d024e is 0x8b, not c3. All detail decoding used small windows from TSV bytes or PE mapping; no whole-.text detail disassembly, no gamemd launch and no dynamic claim.

## Result A: two boolean flag thunks share one virtual tail call

0x723ea0 has exactly three instructions: 8b01 mov eax,[ecx], c6412d01 mov byte [ecx+0x2d],1, ff6048 jmp [eax+0x48]. 0x723eb0 has exactly three instructions: 8b01 mov eax,[ecx], c6412d00 mov byte [ecx+0x2d],0, ff6048 jmp [eax+0x48]. Each body has one memory write and zero direct E8/E9 calls. The literal previous ret is 0x723e9b and the next ret is 0x723f6a, but the tail jmp at 0x723ea6 or 0x723eb6 terminates the useful three-instruction body before the adjacent 0x723ec0 handler. H2 is supported: these are thin wrappers differing only by the boolean flag.

PE raw anchors agree with the decoded rows at 0x723ea0, 0x723ea2, 0x723ea6, 0x723eb0, 0x723eb2 and 0x723eb6. The exact decoded E8/E9 census finds 10 in-edges to 0x723ea0, 9 in-edges to 0x723eb0 and 19 total; 0x6d17a7 and 0x6d17e5 are one pair of callers from the event-id dispatch body. Fake targets 0x723ea1 and 0x723eb1 have zero in-edges. There are zero exact decoded direct edges to 0x6d1770 and 0x6d0a20, consistent with indirect vtable use.

## Result B: three vtables share slot 0, slot 0x48 and the 0x2d flag convention

The three .rdata tables have TSV operand rows 0x7e195c=4, 0x7edfac=2, 0x7f108c=1, with matching .text raw dword hit counts 4, 2 and 1. All three have slot +0 bytes 70176d00 decoding to image VA 0x6d1770 and slot +0x48 bytes 200a6d00 decoding to image VA 0x6d0a20. Slot +4 differs across the three: 0x7fab38, 0x805ea0 and 0x809060. Slot +0x4c is 0x4f45b0 in all three. H2 is supported for the shared dispatch and virtual method convention; no claim is made that one concrete table is live at runtime.

The exact non-stack byte-store census for mov byte ptr [base + 0x2d], value yields 34 rows in five base groups: eax 2, ecx 4, edi 2, edx 1 and esi 25, spanning 30 distinct ret-bounded bodies. The ecx group includes 0x723ea2 with value 1 and 0x723eb2 with value 0. The card-B executor's broader count of 43 rows and 38 bodies also includes nine esp-based stack writes; this is a counting-scope difference, not a contradiction. The separate fake offset 0x2e control has six non-stack rows. The dispatch reads the same flag at 0x6d17a0 and 0x6d17de as mov al, byte ptr [ecx + 0x2d]. Six vptr write sites 0x40d1bc, 0x40d29b, 0x5bda68, 0x5be0b4, 0x6922cb and 0x6cfe6e are byte-verified and carry table values 0x7e195c, 0x7e195c, 0x7e195c, 0x7e195c, 0x7f108c and 0x7edfac respectively; 0x5be9cd is an additional 0x7edfac installer site.

## Recomputation and audit

Free executor task 1715 wrote _r297ai/cardA/evidence.py, result.txt of 301 lines with sha256 31e2e48c6f77160da7f6853d5124d2187cc037a8cfb20c32a4ebb58ec2179258 and SUMMARY_A.md. It succeeded in 28 turns and 222 seconds with no overtime. Free executor task 1716 wrote _r297ai/cardB/evidence.py, result.txt of 355 lines with sha256 130aff3f47f280dbdd6fd0944e2496aff94b9a2671d46f402e96c26a7969e93d and SUMMARY_B.md. It succeeded in 15 turns and 657 seconds with an OVERTIME note because the measured 10.95 minutes exceeded the 8-minute minimum budget; the card requested 80 turns and was completed within that limit.

Lead rule-D script _r297ai/lead/lead_ruleD.py reads raw PE bytes and TSV only and passes 90/90 checks in _r297ai/lead/lead_ruleD.txt. The lead script excludes esp-based stores from the object-field census because esp is a stack pointer, and explicitly verifies the raw dword operand addresses against instruction lengths. No auditor conclusion was used. No gamemd launch, no dynamic claim, no gate or FACT_INDEX edit, no meta-audit topic and no forensic orphan.
