# R297Z Static evidence: shared PAD slot bodies, installers and RTTI separation

Round R297Z static main attack. Two questions were answered from static files on t628 with no gamemd.exe launch and no whole-text Capstone detail disassembly.

Q1. Do the four slot-level collisions between PAD vtables represent byte-identical shared bodies, and do the four vptr installation sites share one direct-call chain? Q2. Does RTTI and inheritance metadata distinguish the four classes, and do the four store sites share one field-write template?

## Verdicts

Q1 H2 with a split result. The two shared slot-1 bodies 0x49ea30 and 0x49eb50 are byte-identical up to ret 4, each 53 bytes with 26 decoded instructions and three dword field accesses. The two shared slot-6 bodies 0x49e9a0 and 0x49ea00 are byte-identical up to ret 4, each 12 bytes with 4 decoded instructions and one dword field access. Thus the collisions are genuine shared implementations. The four vptr installers occupy four disjoint ranges: 0x49eceb in 0x49eccb..0x49ed2a, 0x49ee16 in 0x49ee06..0x49ee56, 0x49efa6 in 0x49ef9b..0x49efe6, 0x49eff6 in 0x49efe9..0x49f036. A whole-corpus scan of 1,392,706 TSV rows with independent e8 rel32 target decoding found exactly one direct caller into any of those ranges: 0x49dbde E8 ed100000 targeting 0x49ecd0. The other three ranges have zero direct callers. Shared slot implementation does not imply one common installer call chain.

Q2 H2. symbols.json resolves the four vtables to four distinct class names, four distinct type_descriptor_va values, four distinct col_va values and four distinct base chains. The vtable-4 RTTI pointers read from PE bytes are four distinct .rdata addresses: 0x7ff560, 0x7ff5c8, 0x7ff5f8 and 0x7ff628, matching the type_descriptor_va values. The four installer sites collapse into two field-write templates, not one: 0x49eceb has a 6-element filtered sequence including call 0x7c8e17 and writes to [esi+0x14] and [esi+0x10], while 0x49ee16, 0x49efa6 and 0x49eff6 share a 4-element template. The template difference does not align one-to-one with the stored vtable value: the two sites storing 0x7e5c04 have different templates, and one 0x7e5c24 site shares the template of one 0x7e5c04 site. No runtime value or dynamic dispatch claim is made.

## Lead recomputation

Lead rule-D scripts lead_recompute.py and lead_recompute2.py were run in one process each and their outputs are lead_recompute.txt and lead_recompute2.txt. They reproduced input hashes, one record per target vtable, 7-of-7 symbol slot matches, the four slot-level collisions with total 4 and whole-array identity false, fake vtable 0x7e5c08 having no record and no array match, the TSV row count and hit counts 13, 2, 7, 6, the eight exact TSV rows and PE bytes, the body byte identity of both shared pairs, the 2 store signatures, the four distinct RTTI pointers, the direct caller counts via both operand-text and e8 rel32 decoding, and positive and negative byte controls. Positive controls: 0x49ea30 begins 53, 0x49e9a0 begins 8b4104, 0x49ee16 begins c706245c7e00, 0x49eff6 begins c706045c7e00. Negative control: 0x49ee17 begins 06245c7e0085, not the aligned store opcode. One lead script initially used the wrong PE optional-header ImageBase offset and was corrected before producing the authoritative output; the corrected output is retained.

## Subagents

Task 1657 was the R297Z card A executor, 13 turns, 134 seconds, no overtime. Task 1658 was the R297Z card B executor, 16 turns, 120 seconds, no overtime. Both were dispatched with work/cn:hy4flash-free and 80 requested turns. All substantive claims were independently recomputed by the lead. Card A result sha256 over its preceding emitted lines is c38d0c318c0fcba2f457f460d3eea7b0bdda3fc29978e855d0584b5730df88fe and was verified. Card B declared sha256_of_all_emitted_lines 267f713c187b444e6b13d3810d1fd64c1a8362ee817e150b3ebb58eb8c755e39 was not reproducible from the retained file using a straightforward newline-joined prefix hash; this affects only a derived aggregate hash, and no substantive number depends on it. The file itself is hash 29c829fa19cb63eac43eeb81ab222f19422c11a4b7db6ec8cebb812b7ecbecb5 for card A result and a17f3f171f58caa137d6ac523ce2f1756c8350df66e2b9d957836d404dc16c20 for card B result.

## Artifacts

_r297/cardA/evidence.py
_r297/cardA/result.txt
_r297/cardA/SUMMARY_A.md
_r297/cardB/evidence.py
_r297/cardB/result.txt
_r297/cardB/SUMMARY_B.md
_r297/lead_recompute.py
_r297/lead_recompute.txt
_r297/lead_recompute2.py
_r297/lead_recompute2.txt

Input hashes:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
ImageBase 0x400000, five PE sections.
