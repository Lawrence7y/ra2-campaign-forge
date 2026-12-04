# R297AK Audit - independent scope reconciliation of the two executor cards

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible verdict exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX or CR invariants. Never accept a claim from prose alone: recompute from raw PE bytes and insn.tsv.

Scope: audit the lead adjudication in /home/t628/projects/ra2-campaign-forge/_r297ak/lead/adjudicate.txt. Recompute independently from insn.tsv and PE bytes:
1. The 34 non-stack byte stores to [base+0x2d] form 30 distinct ret-bounded bodies; 16 of those bodies contain at least one immediate dword store with literal in 0x7e0000..0x810000.
2. The two thin wrappers 0x723ea0 and 0x723eb0 have 10 and 9 exact decoded E8/E9 in-edges; fake targets 0x723ea1 and 0x723eb1 have zero.
3. The caller bodies of those 19 direct call edges contain zero immediate dword stores of any of 0x7e195c, 0x7edfac and 0x7f108c. One caller body 0x4b6c2c contains 18 vptr-like stores in the wide range 0x7e0000..0x810000, none of them one of the three shared tables.
4. The ret-bounded body starting at 0x723e9e has zero exact decoded E8/E9 in-edges to its start but 21 in-range decoded edges into [0x723e9e,0x723f6a], including 0x4b74a7 from body 0x4b6c2c.
5. Therefore Card A H1 and Card B H2 are scope-dependent and not factually contradictory: wide-scope writer coupling 18/30, narrow-scope wrapper disconnection from the 3 shared tables.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297ak/audit/audit.py that reads insn.tsv in one streaming pass and uses bounded PE seeks, then emits all results in one file _r297ak/audit/audit_result.txt. Verify source sha256 first: insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. For each numbered claim print PASS or FAIL with observed numbers and byte anchors. Include positive control bytes e8f1600000 at 0x40100a decoding to call 0x407100 and negative control byte 0x8b at 0x6d024e. Report CR count and backtick count of audit_result.txt and requested-versus-actual turn count.

Verdict discipline: overall VERDICT CONFIRMED only if every substantive claim passes; otherwise REFUTED with exact failed items. Final files: _r297ak/audit/audit.py, _r297ak/audit/audit_result.txt, _r297ak/audit/AUDIT_SUMMARY.md. All files LF only, zero CR and zero backticks.
