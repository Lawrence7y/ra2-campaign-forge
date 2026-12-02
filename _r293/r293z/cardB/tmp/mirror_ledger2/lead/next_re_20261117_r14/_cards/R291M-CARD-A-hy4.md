# R291M Card A (hy4flash-free, exec, task 1160, 80 rounds)

Round: R291M. Work dir: /home/t628/projects/ra2-campaign-forge.
Goal: decide whether the 0x5d5d20 call at 0x5c179a is a repeatable VectorClass element-destructor idiom or a one-off, and identify the element class family.

Question: do other sites in the PE share the exact three-instruction tail seen before 0x5c179a (mov dword ptr [reg+offset], VTABLE, mov [reg+offset2], reg2, call 0x5d5d20) inside a loop, and what class does the installed VTABLE constant 0x7ee390 belong to?

Discriminating observation: for each vtable install of 0x7ee390 in insn.tsv, dump +/-30 instructions; check whether call 0x5d5d20 follows within 16 bytes, whether test byte [esp+8],1 or operator delete follows, and whether the enclosing function contains a backward jmp (loop). Map 0x7ee390 and the two neighbor constants 0x7ee3b0 and 0x7e4db8 via symbols.json vtable_va to class names. Compare the 0x5c163f..0x5c17a2 function instruction body against sibling VectorClass-derived destructors that also call 0x5d5d20. If at least two distinct functions share the idiom and the class is a VectorClass of pointers, H1 (repeatable idiom) holds; if only one, H0 (one-off).

Data sources: ra2bench/gamemd.exe (sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476), _r281_lead/insn.tsv (1392706 rows ascending), out/reverse/symbols.json. IMAGE_BASE=0x400000.

Deliverable script: _r291/r291m/cardA.py. One command, outputs _r291/r291m/cardA.txt. Must print: PE sha256; insn.tsv row count and ascending assertion; all install sites of 0x7ee390, 0x7ee3b0, 0x7e4db8 with addresses and class names; for each site the next 16 bytes of instructions and whether call 0x5d5d20 follows; for each call site to 0x5d5d20 the presence of test byte [esp+8],1 and operator delete within the next 8 instructions; the full instruction list of 0x5c163f..0x5c17a2 with bytes; count of backward short/near jmp in that function; classification of the enclosing function as loop destructor or not; tally of which of the 13 known 0x5d5d20 call sites use the loop idiom. Controls: wrong-offset 0x5c179b and 0x5c1799 must not be operand-text call targets to 0x5d5d20; 0x7ee5f4 must map to Megawealth in symbols.json as a sensitivity check; every install constant must be a known vtable_va. Self-test block at end prints TEST n PASS/FAIL for at least 12 assertions and a final SUMMARY. All output ASCII, no backtick characters, no CR bytes.

Discipline: one-shot command only. No capstone md.detail=True on whole .text; use insn.tsv text and raw PE bytes. Do not infer runtime values. Do not modify any file other than cardA.py and cardA.txt. Report task number 1160 and actual rounds used in the last line.
