# R295 round10 evidence: four vt slot tables and RTTI chains

## Questions and discriminating observations

Q-A: do the four vt values 0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54 start four distinct seven-slot tables, or are they entries in one larger contiguous table? Discriminators: raw eight-dword windows, dword at vt-4, slot0 distinctness, and the fake control 0x7eeb00.

Q-B: do the four values have a genuine MSVC x86 RTTI CompleteObjectLocator chain while the fake control does not? Discriminators: COL signature and location, TypeDescriptor name, CHD and BCD fields, plus negative control.

## Lead recompute

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines.
- Four target windows are seven .text function pointers followed by a .rdata pointer. slot0 values: 0x7eea54 -> 0x5d1a30, 0x7eeb14 -> 0x5d1850, 0x7eeb34 -> 0x5d17b0, 0x7eeb54 -> 0x5d1710. All 28 slot function values are distinct. All 28 slots have zero direct E8 and zero direct E9 references in the corpus, so the function-pointer role is static table evidence, not a call-chain claim.
- COL dwords before each vt: 0x7eea54 -> 0x806990, 0x7eeb14 -> 0x806af0, 0x7eeb34 -> 0x806b58, 0x7eeb54 -> 0x806a88. Each COL has signature zero and a TypeDescriptor in raw-backed .data: DynamicVectorClass<MSSfxEntry>, DynamicVectorClass<MapSelection>, DynamicVectorClass<MSTextEntry>, DynamicVectorClass<Point2D> respectively. Each CHD has signature 0, attributes 0, numBaseClasses 2, and BCA[0].pTypeDescriptor equal to the COL TypeDescriptor.
- Fake vt 0x7eeb00 has COL-style dword 0x5d14a0 in .text, not a valid COL; only six of its first seven dwords are .text pointers. Its slot0 equals slot3 of the real table 0x7eeaf4, confirming a window-alignment artifact rather than a table.
- Lead script _r295/round10/lead/slot_table_recompute.py: 29 PASS / 0 FAIL, sha256 4cf6b158235871ec6a17c80f6d287131a5c7144d4d2898178798c344a7e68509. Output recompute.txt sha256 d9bf2cb445afbd933575d6661f85f9e42c09eaedeaea50661b599e5f9154fb82.
- Family extension script _r295/round10/lead/family_recompute.py: 23 valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00, 16 slot values shared among tables, 8 shared slot values touching the four targets, including 0x5d07f0 shared by 0x7eeb54 and 0x7eeb74. Therefore global slot exclusivity is not the right criterion; distinct slot0 plus COL-prefixed table identity is the supported criterion. Script 5 PASS / 0 FAIL.

## Subagent deliverables and audit

- Free exec #1452 hy4flash-free, 21 turns, 217 seconds, no OVERTIME: _r295/round10/a/evidence_a.py, result_a.txt, SUMMARY_A.md, SLOT_TABLE_VERDICT=H2.
- Free exec #1453 hy4flash-free, 19 turns, 142 seconds, no OVERTIME: _r295/round10/b/evidence_b.py, result_b.txt, SUMMARY_B.md, RTTI_VERDICT=H2.
- DeepSeek audit #1454, 50 turns, 375 seconds, truncated_at_max_turns but produced complete artifacts; AUDIT_VERDICT=PASS, Q_A_VERDICT=H2, Q_B_VERDICT=H2, 11/11 controls PASS. Rule D lead rerun of audit.py is byte-identical: sha256 225195c48be90c90806688c5923151e99bdd106763588c0080e866cbbe61e803. Audit independently found the 23-table family and the alignment nature of the fake control; both were reproduced by lead family_recompute.py.
- No invariant file changed by subagents; no gamemd.exe launch; no whole-text capstone detail disassembly; no orphan process.

## Verdict

Q-A H2: the four targets are distinct COL-prefixed seven-function slot tables. Q-B H2: all four have valid RTTI chains and the fake control fails. No runtime object identity is promoted; no FACT_INDEX or gate writes. The stronger family finding is that these four span DynamicVector and Vector class pairs, and slot functions can be shared across sibling tables.
DONE
