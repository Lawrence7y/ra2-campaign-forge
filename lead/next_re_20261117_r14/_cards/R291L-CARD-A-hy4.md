# R291L Card A (hy4flash-free, exec, task 1151, 80 rounds)

Round: R291L. Work dir: /home/t628/projects/ra2-campaign-forge.
Goal: attribute all 13 static reference sites to 0x5d5d20 (the shared base destructor proxy) to class families, using the vtable-install instruction immediately preceding each site.

Question: do the 13 sites form six (stub, scalar-deleting-dtor) pairs installed by the six Initializer factory constructors plus one Megawealth pair, or is there another grouping?

Discriminating observation: for each reference site, scan backwards to the nearest mov dword ptr [ecx or esi], IMM instruction that installs a vtable constant; map that constant via symbols.json vtable_va to a class; distinguish jmp-stub form from call+test[esp+8]+delete+ret4 scalar dtor form. If every site has exactly one such install and the class map is 6 Initializer game-mode classes + Megawealth, H1 holds. Otherwise H0.

Data sources: ra2bench/gamemd.exe (sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476), _r281_lead/insn.tsv (1392706 rows, ascending), out/reverse/symbols.json (988 classes). IMAGE_BASE=0x400000.

Deliverable script: _r291/r291l/cardA.py. One command, outputs _r291/r291l/cardA.txt. Must print: PE sha256, insn.tsv row count and ascending assertion, EXE ImageBase; for each of the 13 sites address and mnemonic (6 jmp + 7 call); for each site the preceding vtable install address, register, 8-hex-digit constant, and class name from symbols.json; the install-constant to class mapping table for all distinct constants found; classification stub versus scalar dtor; count of sites with exactly one preceding install; counts per class family; tally jmp/call by family. Controls: wrong-offset sites 0x5c0e17/0x5c0fea/0x5c944a must have zero operand-text references to 0x5d5d20; each install constant must appear as some class vtable_va; all 13 reference addresses must be unique and the site count exactly 13. Self-test block at end prints TEST n PASS/FAIL for at least 12 assertions and a final SUMMARY. All output ASCII, no backtick characters, no CR bytes.

Discipline: one-shot command only. No capstone md.detail=True on whole .text; use insn.tsv text and raw PE bytes. Do not infer runtime values. Do not modify any file other than cardA.py and cardA.txt. Report task number 1151 and actual rounds used in the last line.
