# R293DC Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in card, scripts, or output. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293dc_cardA. Use ONE Bash command with a heredoc Python script to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: out/reverse/symbols.json declares six concrete Initializer subclasses of MultiplayerGameMode, each with exactly 2 virtual functions. Are their declared vtable_va and vfunc slots real and verifiable in the PE bytes, and are the six vtables distinct? This decides whether the symbols.json RTTI map for these six classes can be promoted to a byte-backed FACT, and whether any two subclasses actually share a vtable.

The six classes and their symbol-declared data (verify, do not assume):
- InitializerBase@MultiplayerGameMode: vtable_va 007EEE74, type_descriptor 008309C0, col 00807068, vfuncs 005D7FD0, 004C9150.
- FreeForAll: vtable_va 007EEE8C, type_descriptor 00830A28, col 008070B8, vfuncs 005D8070, 005D8270.
- MPCooperative: vtable_va 007EEE80, type_descriptor 00830B88, col 00807248, vfuncs 005D8090, 005D82B0.
- MultiplayerBattle: vtable_va 007EEEBC, type_descriptor 00830B40, col 008071F8, vfuncs 005D7FF0, 005D8170.
- MultiplayerManBattle: vtable_va 007EEEB0, type_descriptor 00830AF8, col 008071A8, vfuncs 005D8010, 005D81B0.
- MultiplayerSiege: vtable_va 007EEEA4, type_descriptor 00830AB0, col 00807158, vfuncs 005D8030, 005D81F0.
- UnholyAlliance: vtable_va 007EEE98, type_descriptor 00830A68, col 00807108, vfuncs 005D8050, 005D8230.
There are seven entries including the base. Report each distinctly.

Discriminating observations: H1 (byte-backed, distinct) requires each vtable_va dword[0] and dword[1] in the PE to equal the two declared vfunc addresses (little-endian), the slot va-4 to hold the declared col_va, and the seven vtables to be pairwise distinct at the dword level. H2 (shared or aliased) requires two or more classes to resolve to the same vtable_va or identical slot dword pairs. H3 (symbol drift) requires PE bytes to disagree with the declared vfuncs or col_va. Report which hypothesis holds and do not infer runtime behavior.

Read-only corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv with 4 tab-separated columns address bytes mnemonic operand, 1392706 rows sorted by address. Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, image base 0x400000. Symbols: /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json. Tools: python3, pefile, capstone. Anti-OOM: scan TSV text rows only; detail disassembly only in small windows of at most 64 bytes at hits; never call md.disasm with detail=True on the whole .text.

Required one-shot evidence sections:
T1. Load symbols.json. For each of the seven classes, locate its entry by exact name and print the declared vtable_va, type_descriptor_va, col_va, vfunc_count, and vfuncs list. Assert vfunc_count == 2 for all seven. Report total count.
T2. Use pefile to map each virtual address to a file offset and read raw dwords. For each class: print hex window of 32 bytes at vtable_va, the values of dword[vtable_va+0], dword[vtable_va+4], and dword[vtable_va-4]. Compare dword[0] and dword[1] against declared vfuncs, and dword[-4] against declared col_va. Report match or mismatch per class.
T3. RTTI chain verification: for each class read the COL at vtable_va-4, then read dword[col+0xc] (should equal type_descriptor_va), then read dword[type_descriptor+8] and print the name string. Compare the name string to the class name. Report match or mismatch per class. Positive control: the name string for FreeForAll should contain Initializer and FreeForAll.
T4. Pairwise distinctness: build the set of vtable_va and the set of (dword0,dword1) pairs across the seven classes. Report counts and list any collisions. Also compute pairwise Hamming-style byte differences of the 8-byte slot region for any pair sharing a va, and report whether any two are byte-identical.
T5. Verdict H1, H2, or H3 with exact addresses. State which classes are byte-backed and distinct, which mismatch, and whether any definite subclass role can be named from static bytes alone. Do not infer runtime values.

Self-check: print sha256 prefix of insn.tsv and gamemd.exe, row count, output line count, backtick count in output equal to 0, CR count equal to 0, and a short pass/fail table for T2 PE matches, T3 RTTI name matches, and T4 distinctness. Write the script to /home/t628/projects/ra2-campaign-forge/_r293/r293dc_cardA/cardA.py and the output to /home/t628/projects/ra2-campaign-forge/_r293/r293dc_cardA/cardA.txt.
