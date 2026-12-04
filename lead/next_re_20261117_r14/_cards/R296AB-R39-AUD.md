# R296AB Card AUD - cross-family read-only audit

You are a read-only cross-family auditor on t628. Requested budget: 50 turns, one shot. Do NOT launch gamemd.exe. Do NOT use whole-text detail disassembly. Do NOT modify any file except _r296ab/audit/audit_out.txt. All files you write must be LF-only and contain no backtick characters.

Audit the two executor reports for R296AB. The lead will independently recompute every conclusion; your job is to flag unsupported claims precisely. Inputs: _r296ab/cardA/result.txt, SUMMARY_A.md, evidence.py; _r296ab/cardB/result.txt, SUMMARY_B.md, evidence.py; corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

Perform these checks and nothing else, in one script invocation that writes _r296ab/audit/audit_out.txt:
P1 assert sha256 of both corpora and PE; assert each result.txt and SUMMARY has no CR bytes and no backticks.
P2 verify from the PE that slot dwords at 0x7e5b88 and 0x7e5ba0 are 0x499cc0 and 0x499da0 and that slot+4 dwords are both 0x4c9150; verify raw bytes at 0x4c9150 begin with 33c0c390 and have at least seven 90 bytes after.
P3 verify from the TSV with a single streaming pass the exact-token counts of 0x7e5b88, 0x7e5ba0, 0x4c9150, 0x7c8b3d, 0x499cc0, 0x499da0 and their fake controls, using boundary-aware matching, and compare with card reports.
P4 verify from the PE that bytes at 0x7ff4f8 and 0x7ff560, when decoded as dwords, have a zero/zero/zero header and .rdata plus .text pointers consistent with MSVC COL layout, and report any mismatch.
P5 verify that the 110 c706 body sets are disjoint, 58 for 0x7e5b88 and 52 for 0x7e5ba0, and that all 110 have conditional call target 0x7c8b3d immediately after the store.
P6 verify that no evidence.py launches gamemd.exe, uses whole-text md.detail disassembly, or writes outside its own card directory.
P7 verify verdict lines VERDICT_A and VERDICT_B exist, are H1, H2 or H3, and are consistent with the numeric evidence printed in the same result.txt.
P8 report any discrepancy between a SUMMARY claim and its result.txt support, quoting the exact claim text.
P9 report whether card B performs an independent metadata check rather than merely restating card A numbers; mark FAIL if card B has no script-generated RTTI decoding.
P10 report whether both cards finish without assertion failures and whether the result.txt sha256 in each SUMMARY matches the actual result.txt sha256.

Finish in one invocation and write audit_out.txt with one PASS or FAIL line per check P1 through P10 plus a final AUDIT_VERDICT line. Do not iterate command by command.
