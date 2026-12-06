# R312 Static Evidence: indirect-slot reachability and copy-on-write at field +0x50

All numbers below were measured from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no dynamic values, and no gate or FACT_INDEX modification.

## Questions and distinguishing observations

Q1: does static reachability to 0x7d1472 exist beyond the decoded body through the indirect slots 0x7e12ac and 0x7e12b8? Distinguishing observation: exact call and jmp xrefs to 0x7d1472, decoded rows at 0x7dcec2 and 0x7dceda, all exact operand uses of both slots, and the eight file-backed dwords in the two pointer windows.

Q2: is the lifecycle-linked 0x7d482c body a copy-on-write installer of the 0x87cb20 table, or a distinct-table write? Distinguishing observation: the 0x87cb20 check against [esi+0x50], the allocation and replacement of that field, the call receiving the old table value, and the destructor branch that skips freeing the shared table.

## Corpus anchors

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
All three hashes and the row count were reproduced by lead, both executors and the auditor; the auditor's first pass wrote 1392705 because it skipped the header row, then marked ROW_COUNT FAIL and mislabeled A1/A2 as REFUTED despite measuring zero xrefs and the correct dword array. Lead rule-D is authoritative.

## Q1 verdict H2, lead rule-D

Direct call xrefs to 0x7d1472 are zero and direct jmp xrefs are zero. Fake targets 0x7d1473, 0x7e12ad and 0x7e12b9 all have zero exact call/jmp hits.

The alleged thunks are not direct branches to 0x7d1472. The decoded rows are 0x7dcec2 ff25ac127e00 jmp dword ptr [0x7e12ac] and 0x7dceda ff25b8127e00 jmp dword ptr [0x7e12b8]. Both PE byte anchors match the TSV byte column.

Exact slot operand census: 0x7e12ac has four hits at 0x7d13b4, 0x7d143f, 0x7d150a and 0x7dcec2; 0x7e12b8 has three hits at 0x7d141b, 0x7d148a and 0x7dceda. The pointer windows are .rdata dwords 0x410d58, 0x410d38, 0x410d7c, 0x410d8c, 0x410d8c, 0x410d9a, 0x410dae and 0x410dc0. None equals 0x7d1472, 0x7dcec2 or 0x7dceda. Under the published static predicate the pointer tables do not establish additional reachability to 0x7d1472, verdict H2.

## Q2 verdict H1, lead rule-D

The whole TSV has exactly three decoded rows with token 0x87cb20: 0x7d13fc mov dword ptr [eax+0x50], 0x87cb20; 0x7d14ed cmp eax, 0x87cb20; and 0x7d4888 mov edi, 0x87cb20. Fake token 0x87cb21 has zero hits.

The strict body of 0x7d482c has 105 rows. The relevant chain is 0x7d4881 call 0x7d140b, 0x7d4886 mov esi,eax, 0x7d4888 mov edi,0x87cb20, 0x7d488d cmp dword ptr [esi+0x50],edi, 0x7d4890 jne 0x7d48b9, 0x7c9430 allocation, 0x7d48a0 mov dword ptr [esi+0x50],eax, 0x7d48af push edi, and 0x7d48b1 call 0x7d0a20. The old shared-table value is therefore preserved in edi and passed as copy source after a private replacement is installed.

The destructor-style body at 0x7d14ea loads +0x50 into eax, 0x7d14ed compares with 0x87cb20, and 0x7d14f2 je 0x7d14fb skips the free call at 0x7d14f4 and 0x7d14f5. This matches the copy-on-write installation, verdict H1.

A plus-0x50 write census produced 1633 broad rows and the auditor produced 893 under a narrower predicate; neither number is used for the verdict because the verdict rests on the exact 0x87cb20 chain and the explicit decoded addresses above.

## PE byte anchors

- 0x7dcec2 off 0x3dcec2: ff25ac127e00ff25
- 0x7dceda off 0x3dceda: ff25b8127e00ff25
- 0x7e12ac off 0x3e12ac: 580d4100380d41007c0d41008c0d4100
- 0x7e12b8 off 0x3e12b8: 8c0d41009a0d4100ae0d4100c00d4100
- 0x7d4888 off 0x3d4888: bf20cb8700397e50
- 0x7d488d off 0x3d488d: 397e507527ff35a0
- 0x7d48a0 off 0x3d48a0: 8946500f84b90000
- 0x7d14ed off 0x3d14ed: 3d20cb8700740750
- 0x7d13fc off 0x3d13fc: c7405020cb8700c7

All code anchors match the TSV byte column. The two .rdata pointer tables have no decoded TSV row of their own and are N_A for TSV-byte comparison.

## Controls and task accounting

- Positive Q1: thunk rows at 0x7dcec2 and 0x7dceda and exact slot hits present, PASS.
- Negative Q1: fake 0x7d1473, 0x7e12ad and 0x7e12b9 zero, PASS.
- Positive Q2: 0x87cb20 rows at 0x7d13fc and 0x7d4888 plus PE agreement, PASS.
- Negative Q2: fake 0x87cb21 zero, PASS.
- Lead rule-D: _r312/lead/ruleD_recompute.txt; full stream _r312/lead/ruleD_full.txt.
- Task 1859, free executor, succeeded, 16 turns, 9.28 min, wait budget 8.0 min, OVERTIME flagged by wait. Verdict H2.
- Task 1860, free executor, succeeded, 20 turns, 6.70 min, no overtime. Verdict H1.
- Task 1861, free auditor, succeeded. A1 measured zero xrefs but was marked REFUTED because of a header-skipped row count; A2 likewise marked REFUTED; B1 PASS; B2 REFUTED because its predicate searched for a jump at target 0x7d14f2 instead of the decoded jump at 0x7d14ed. Lead independently recomputed all numbers before using the audit.

## Scope

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime values, no whole-text detail disassembly, no orphan process, no gate or FACT_INDEX change, and no dynamic reachability claim. Evidence scripts and text deliverables are LF only and free of backticks.
