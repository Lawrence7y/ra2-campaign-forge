# R291N Card B (hy4flash-free, exec, 80 rounds)

Round: R291N. Work dir: /home/t628/projects/ra2-campaign-forge.
Request 80 rounds; deliver as soon as results are reproducible.

Goal: independently test two hypotheses about 0x5d5d20 using bytes and RTTI, without reading cardA.py or cardA.txt. Question Q2: is 0x5d5d20 a hidden virtual slot on a common base of the seven scalar destructor classes (H1), or a non-virtual shared code tail called directly (H0)? Discriminating observation: (a) if any of the 988 classes has vfunc 0x5d5d20 in a slot, H1 gains support; if none, H1 requires an undeclared base, so inspect the RTTI inheritance chain of the seven vtable classes identified by the call-site vtables in R291M evidence (0x7ee184, 0x7ee424, 0x7ee50c, 0x7ee5f4, 0x7ee6fc, 0x7ee814, 0x7ee390) and check whether any base class declares 0x5d5d20 as a vfunc; (b) disassemble the 0x5d5d20 function body from insn.tsv and check whether it ends in ret and uses [ecx+offset] vtable dispatch consistent with a virtual destructor proxy, and whether it is reachable via any vtable slot in the PE. If no vfunc slot anywhere equals 0x5d5d20 and no base chain declares it, H0.

Data sources: ra2bench/gamemd.exe (sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476), _r281_lead/insn.tsv (1392706 rows ascending), out/reverse/symbols.json. IMAGE_BASE=0x400000. R291M evidence file _r291/r291m/EVIDENCE_R291M.md may be read for the seven vtable constants but NOT cardA.py or cardA.txt.

Deliverable script: _r291/r291n/cardB.py. One command, outputs _r291/r291n/cardB.txt. Must print:
1. PE sha256, insn.tsv row count and ascending assertion, symbols.json class count, total vfuncs, and total vtable_va entries.
2. Count of classes whose vfuncs list contains 005D5D20; list any hits with class name, slot index and vtable_va. Also count vfuncs equal to 005D5D21 through 005D5D2F and report the tally.
3. For each of the seven vtable constants, map via symbols.json vtable_va to class name; print its bases chain recursively up to three levels and for each ancestor class print whether 005D5D20 is among its vfuncs. Print a final tally of base-chain 005D5D20 hits.
4. Read PE bytes at each vtable address (file offset via section mapping) for vfunc_count dwords and print the exact slot list; check whether 0x5d5d20 appears in any slot across all seven; report hit count.
5. Dump the instruction body of 0x5d5d20 from insn.tsv until the first ret; print each instruction address, raw bytes, mnemonic, operands; count instructions, count indirect call or jmp through register, count references to [ecx+offset] with nonzero offset, count vtable-install immediates.
6. Controls: wrong-offset 0x5d5d21 and 0x5d5d1f must have zero operand-text call-target references in insn.tsv and zero vfunc hits in symbols.json; sensitivity control 0x7eed60 (R291L known 0x5d5d20 base delegation proxy) must appear as a vfunc somewhere in symbols.json and report its classes.
7. Self-test block prints TEST n PASS/FAIL for at least 14 assertions and a final SUMMARY line with PASS, FAIL counts and verdict H0 or H1.

Discipline: one-shot command only. No capstone md.detail=True on whole .text; use insn.tsv text and raw PE bytes. Do not infer runtime values. Do not modify any file other than cardB.py and cardB.txt. All output ASCII; no backtick characters and no CR bytes in any file. Report task number and actual rounds used in the last line of cardB.txt.
