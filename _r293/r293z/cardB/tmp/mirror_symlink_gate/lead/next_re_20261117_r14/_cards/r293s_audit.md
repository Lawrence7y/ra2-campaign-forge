# R293S Audit - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Never start gamemd.exe. Never inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks in any script or evidence file. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293s/audit. Your job is to independently verify or refute the lead claims below by measuring the raw PE bytes, the TSV and symbols.json yourself. Deliver one audit.txt plus one audit.py that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 50 turns and do all commands up front in one batch; do not grind the budget with one-command-at-a-time probing.

Lead claims to audit:

C1 EXE sha256 equals 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000, five sections, insn.tsv has 1392706 rows with strictly ascending addresses, symbols.json has 988 classes.

C2 There are exactly four strict +0x38 vptr-form sites at 0x490556, 0x5d5d59, 0x5d7f56 and 0x5f1966. Define strict form as three consecutive TSV instructions: mov r32,[base32+0x38], then cmp or test involving that same r32, then a conditional jump; within the next few instructions the pointee first dword is loaded and an indirect call is made through it. All four sites have raw bytes 8b4e38 and seed base register esi.

C3 Containing function boundaries measured by nearest preceding ret plus alignment nops to entry and first ret after the site are these triples of site, entry, first ret, instruction count: 0x490556, 0x490490, 0x490b8a, 630; 0x5d7f56, 0x5d7f20, 0x5d7fc7, 60; 0x5f1966, 0x5f1960, 0x5f19b9, 37; 0x5d5d59, 0x5d5d20, 0x5d5dad, 55.

C4 symbols.json has vtable_va 007EED60 with class MultiplayerGameMode and 007EEE54 with class ?$VectorClass@PAVMultiplayerTeam@@. The function at 0x5d7f20 stores 0x7eed60 at 0x5d7f26 and 0x7eee54 at 0x5d7f86; the function at 0x5d5d20 stores 0x7eed60 at 0x5d5d29 and 0x7eee54 at 0x5d5d89. Functions at 0x490490 and 0x5f1960 have no vtable_va immediate store.

C5 Caller counts for the four containing function entries measured both by TSV call operand and by raw .text E8 rel32 relative-byte scan are: 0x490490 has 3 callers at 0x49040a, 0x4911df, 0x49121a; 0x5d7f20 has 0 callers; 0x5f1960 has 6 callers at 0x5f0227, 0x5f1673, 0x5f16b0, 0x5f1bab, 0x5f3673, 0x5f36b0; 0x5d5d20 has 7 callers at 0x5c0fe9, 0x5c179a, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549. The two independent methods must agree in count and source addresses.

C6 One executor Card A erroneously reported that 0x7eed60 and 0x7eee54 are not vtable_va values; the lead attributes this to a normalization bug because it keys vtable_va with a leading zero while the TSV operand is written without one. Verify that the values are indeed present in symbols.json and that normalization resolves the discrepancy.

C7 Conclusion: the four sites share one deref code shape, but only the 0x5d7f56 and 0x5d5d59 containing functions install identifiable vtable immediates, while 0x490556 and 0x5f1966 receive their object pointer from the function-entry this pointer and cannot be class-resolved from static bytes alone.

Inputs: ra2bench/gamemd.exe, _r281_lead/insn.tsv, out/reverse/symbols.json, and the two executor outputs _r293/r293s/cardA/cardA.txt and _r293/r293s/cardB/cardB.txt for context only. Use md.disasm_lite for any wide scan; capstone detail only on individual addresses; never materialize a 4MB md.detail=True disassembly; stream any wide scan in chunks no larger than 64KB.

Output audit.txt with one line per claim C1 through C7 marked CONFIRMED, PARTIAL or REFUTED plus the exact measured numbers and byte sequences supporting each verdict, a section listing any additional finding with its measured evidence, and a SELF-CHECK section with at least 15 PASS or FAIL lines. After writing both files, run audit.py once and report PASS and FAIL counts in the final response. All files LF only, zero CR, zero backticks.
