# R297AO Static Binary Evidence - post-call vptr store bases and dispatch edge conventions

## Questions and discriminators

Q1 asks whether the three post-call vtable slot zero stores at 0x5bda68, 0x5be0b4 and 0x6922cb write object local vptr fields or pointer into a shared global table, and whether the three enclosing writers form one construction family. H1 requires a common heap-style base derivation or one exact caller chain. H2 follows when the destination is a register base plus 0x5518 from a caller this pointer and the three exact E8 caller addresses differ.

Q2 asks whether the dispatch pair 0x6d1770 and 0x6d17b1 receives any decoded cross-body edge under consistent body definitions. H1 requires a decoded edge from another body. H2 follows when every incoming flow is internal, nop adjacency or token only.

## Inputs and provenance

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000. Free executor task 1738 used 21 turns and 323 seconds, no OVERTIME, delivered cardA evidence.py, result.txt and SUMMARY_A.md with verdict H2. Free executor task 1739 hit error_max_turns after 61 turns and 1215 seconds with OVERTIME; partial cardB files remain but were not adopted directly. Free auditor task 1740 used 11 turns and 229 seconds, no OVERTIME, delivered audit_r297ao.py and audit_out.txt with 6/6 assertions. Auditor prose was not adopted directly. Lead rule D script _r297ao/lead/lead_ruleD.py recomputed 28 checks with 28 PASS and 0 FAIL after correcting three lead side expectation errors. No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit.

## Result A: object local vptr stores with three distinct callers

The three stores are c7 86 18 55 00 00 5c 19 7e 00 at 0x5bda68, c7 85 18 55 00 00 5c 19 7e 00 at 0x5be0b4 and c7 86 18 55 00 00 8c 10 7f 00 at 0x6922cb. ModRM byte 0x86 or 0x85 is mod=2, reg=0, disp32=0x5518 with base register esi or ebp. The bases are set from ECX at 0x5bda41, 0x5bdf75 and 0x692291. These are register-relative writes to a caller supplied this object at field offset 0x5518, not absolute shared table installs.

The enclosing writer body starts are 0x5bda40, 0x5bdf70 and 0x692290. Exact decoded E8 in-edges are 0x40d195, 0x67e870 and 0x5bda43 respectively, three distinct sources. The preceding calls before the stores are 0x5bda43 to 0x692290, 0x5be0a8 to 0x5be9b0 and 0x692293 to 0x6cfe20. No body shows a heap allocation or new style call that creates its own base. Thus the object-local writing is established, but one construction family H1 is refuted and H2 holds. Fake store 0x5bda69 has no exact row, fake body 0x5bda41 has zero E8 edges and positive control 0x692293 to 0x6cfe20 passes.

## Result B: one cross-body jne into the second dispatch body

Under the first-real-instruction body convention, 0x6d1770 and 0x6d1779 belong to body 0x6d1770 through 0x6d17ae, while 0x6d17b1 belongs to body 0x6d17b1 through 0x6d17ec. Under the nop-inclusive convention, the first body begins at 0x6d176e and the second still at 0x6d17b1. Exact decoded rel32 E8, E9 and rel8 EB edges into either dispatch start are zero. One decoded rel8 edge exists: 0x6d1779 bytes 7536 jne to 0x6d17b1, crossing the ret at 0x6d17ae under both conventions. Fall-through adjacency into 0x6d17b1 is suppressed because the predecessor at 0x6d17ae is a ret. Token hits for 0x6d17b1 are one, the same jne; token hits for 0x6d1770 and fake 0x6d1771 are zero. Verdict H1 for the existence of one cross-body decoded entry, with the caveat that this is a conditional branch between adjacent dispatch thunks, not a direct call.

## Recomputation and accounting

The auditor confirms token counts 0x7e195c equals 4, 0x7edfac equals 2, 0x7f108c equals 1, 0x6d17b1 equals 1 and both fake tokens zero; E8 counts one each into 0x5bda40, 0x5bdf70, 0x692290 and 0x6cfe20 with zero into 0x5bda41; dispatch decoded edges consist solely of the 0x6d1779 jne; five PE anchors are nonempty. The lead rule D checks all of these again and additionally checks ModRM destination forms, this-pointer base origins, nearest calls, body boundaries and controls. Artifacts: _r297ao/cardA, _r297ao/cardB, _r297ao/audit and _r297ao/lead. All reviewed files are LF with zero CR and zero backticks. No orphan forensic process remained at closeout.
