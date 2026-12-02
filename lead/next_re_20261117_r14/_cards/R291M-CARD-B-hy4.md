# R291M Card B (hy4flash-free, exec, task 1161, 80 rounds)

Round: R291M. Work dir: /home/t628/projects/ra2-campaign-forge.
Goal: independently establish which class families own the three vtables 0x7ee3b0, 0x7e4db8, and 0x7ee390 seen near the 0x5c179a call, and whether their RTTI and vfuncs support a common VectorClass template family.

Question: do symbols.json entries for 0x7ee3b0, 0x7e4db8, and 0x7ee390 show a shared VectorClass base and consistent RTTI chains, or are they unrelated classes that merely co-occur in one function?

Discriminating observation: find each vtable_va in symbols.json, report class name, bases, vfunc_count, and RTTI fields (vftable COL/pTD chain). Verify each vtable in the PE: read 52 or as many dword slots as the JSON vfunc_count states, compare slot by slot to JSON vfuncs list, report mismatches. Check whether any slot points to 0x5d5d20 or to the vector element destructor region 0x5c163f..0x5c17a2. Search all classes for names containing VectorClass and compare their vtable structure to these three. If all three are VectorClass instantiations with the same vfunc signature pattern, H1 (shared template family) holds; otherwise H0.

Data sources: ra2bench/gamemd.exe, out/reverse/symbols.json, _r281_lead/insn.tsv if needed for operand text. IMAGE_BASE=0x400000. EXE sha256 baseline 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Deliverable script: _r291/r291m/cardB.py. One command, outputs _r291/r291m/cardB.txt. Must print: EXE sha256; for each of the three vtables the JSON record with all fields; PE dword slot dump bounded by vfunc_count with address, raw dword, JSON expected value and equality flag; count of matching and mismatching slots per vtable; RTTI chain fields resolved to strings if present; list of all VectorClass-named classes and their vfunc_count; wrong-offset controls for 0x7ee3b1, 0x7e4db9, 0x7ee391 returning no exact vtable_va match; sensitivity control that 0x7ee5f4 is found exactly with class Megawealth. Self-test block at end prints TEST n PASS/FAIL for at least 12 assertions and final SUMMARY. All output ASCII, no backticks, no CR bytes.

Discipline: one-shot command only. No capstone full-detail disassembly of whole .text. Do not infer runtime values. Do not modify files other than cardB.py and cardB.txt. Report task number 1161 and actual rounds used in the last line.
