# R297X Static evidence: four PAD vtables and vptr-store contexts

Round R297X static main attack. Two questions were answered from static files on t628 with no gamemd.exe launch and no whole-text Capstone detail disassembly.

Q1. Do the code paths installing the PAD vptrs 0x7e5c24 and 0x7e5c04 write the same fields? Q2. Are the seven-slot arrays of the four PAD-related vtables distinct, and do PE bytes agree with symbols.json?

## Verdicts

Q2 H2 under the card's strict criterion. No whole vtable array is shared by two vtables, but PE bytes show exactly four slot-level collisions across the six vtable pairs: 0x7e5bc4 and 0x7e5c24 share slot 1 0x49ea30 and slot 6 0x49e9a0; 0x7e5be4 and 0x7e5c04 share slot 1 0x49eb50 and slot 6 0x49ea00. All four PE arrays match symbols.json 7 of 7, all spans are in .rdata, and all 28 slot dwords are in .text. Fake vtable 0x7e5c08 has no symbol record and its seven-slot span equals none of the four arrays.

Q1 mixed result. The exact operand-token census in one TSV pass found 13 hits for 0x7e5bc4, 2 for 0x7e5be4, 7 for 0x7e5c04 and 6 for 0x7e5c24 across 1,392,706 rows. Seventeen [esi] store sites were identified. The slot0 bodies at 0x49ee16 and 0x49efa6 for 0x7e5c24 and 0x49eff6 for 0x7e5c04 each write [esi+4]=0, byte [esi+0xd]=0 after reading it, and [esi+8]=0, with two calls to 0x7c8b3d. The 0x7e5c04 site at 0x49eceb has a different bounded 24-row context: writes [esi+4] from ecx then eax, byte [esi+0xd]=1, [esi+0x14]=0xa and [esi+0x10]=0, with one call to 0x7c8e17. Therefore a blanket same-field-signature claim is refuted for all 0x7e5c04 stores, while three slot0 bodies share the known template. No runtime execution-order or dynamic-dispatch claim is made.

## Lead recomputation

The lead rule-D script lead_recompute.py was run in one process and its output is lead_recompute.txt. It reproduced input hashes, the four symbols.json records, PE 32-byte spans, 7-of-7 symbol matches, the 4 shared slot pairs, the fake-vtable control, TSV row count and hit counts, all 17 [esi] store sites, the four bounded contexts, and positive and negative byte controls. Positive controls: 0x49ee16 begins c706245c7e00, 0x49eff6 begins c706045c7e00, 0x49d6af begins e84c040000. Negative control: 0x49ee17 begins 06245c7e0085, not the expected store opcode.

## Subagents

Task 1653 was R297X cardA executor, task 1654 was R297X cardB executor, and task 1655 was R297X cardA/B auditor, all dispatched with work/cn:hy4flash-free and 80 requested turns. At the time of this evidence write the wait_subagents collection was still running and no cardA, cardB or audit artifacts had appeared; no subagent claim is used in this evidence. The lead independently recomputed every numeric claim above. If artifacts appear after this write they are supplementary, not load bearing.

## Artifacts

lead/next_re_20261117_r14/_r297x/lead_recompute.py
lead/next_re_20261117_r14/_r297x/lead_recompute.txt

Input hashes:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
ImageBase 0x400000, five PE sections.
