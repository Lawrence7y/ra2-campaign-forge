# R297AJ Audit - independent cross-check of 0x6d0a20 and 0x2d writer census

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible verdict exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX or CR invariants. Never accept a claim from prose alone: recompute from raw PE bytes and insn.tsv.

Scope: audit these lead recomputation claims in /home/t628/projects/ra2-campaign-forge/_r297aj/lead/lead_ruleD.txt and executor Card A in _r297aj/cardA/SUMMARY_A.md.
1. The ret-bounded body containing 0x6d0a20 starts after the ret at 0x6d0a12, has entry 0x6d0a20, first ret at 0x6d0e44 with bytes c20400, and contains 367 TSV rows including padding nops. Decode the small window from PE bytes only.
2. Inside that body there are zero read or write accesses to displacement 0x2d, and 4 reads of caller stack byte [esp+0x50] tested by test al,al at 0x6d0a64; this-relative accesses use esi displacements 0x551c, 0x5544, 0x5545 and 0x5546.
3. Exact decoded E8/E9 in-edges to 0x6d0a20 are zero, TSV operand-token rows mentioning 6d0a20 are zero, and PE raw little-endian dword occurrences in .text are zero.
4. Non-stack byte stores with operands byte ptr [BASE + 0x2d], SOURCE where BASE is eax/ecx/edi/edx/esi total 34 rows with groups eax 2, ecx 4, edi 2, edx 1, esi 25, spanning 30 distinct ret-bounded bodies.
5. The two thin wrappers 0x723ea0 and 0x723eb0 have exact decoded E8/E9 in-edge counts 10 and 9, and 0x6d1770 has zero such edges.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297aj/audit/audit.py that reads insn.tsv in one streaming pass and uses bounded PE seeks, then emits all results in one file _r297aj/audit/audit_result.txt. Verify source sha256 first: insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. For each numbered claim print PASS or FAIL with observed numbers and byte anchors. Include positive control bytes e8f1600000 at 0x40100a decoding to call 0x407100 and negative control byte 0x8b at 0x6d024e. Report CR count and backtick count of audit_result.txt and requested-versus-actual turn count.

Verdict discipline: overall VERDICT CONFIRMED only if every substantive claim passes; otherwise REFUTED with exact failed items. Final files: _r297aj/audit/audit.py, _r297aj/audit/audit_result.txt, _r297aj/audit/AUDIT_SUMMARY.md. All files LF only, zero CR and zero backticks.
