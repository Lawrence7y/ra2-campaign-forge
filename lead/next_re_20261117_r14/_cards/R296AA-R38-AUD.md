# R296AA Card AUD - cross-family read-only audit

You are a read-only cross-family auditor on t628. Requested budget: 50 turns, one shot. Do NOT launch gamemd.exe. Do NOT use whole-text detail disassembly. Do NOT modify any file except _r296aa/audit/audit_out.txt. All files you write must be LF-only and contain no backtick characters.

You are auditing the two executor reports for round R296AA. The lead session will independently recompute every conclusion; your job is to check whether each stated claim is supported by the artifacts and flag unsupported claims precisely.

Inputs to read:
- _r296aa/cardA/result.txt and _r296aa/cardA/SUMMARY_A.md (executor A, vtable slot provenance)
- _r296aa/cardB/result.txt and _r296aa/cardB/SUMMARY_B.md (executor B, writer body reachability)
- _r296aa/cardA/evidence.py and _r296aa/cardB/evidence.py (methods)
- corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000

Perform these checks and nothing else, in one script invocation that writes _r296aa/audit/audit_out.txt:
P1 assert the sha256 of both corpora and the PE; assert each result.txt and SUMMARY has no CR bytes and no backticks.
P2 verify that result.txt contains exact token counts for 0x499cc0, 0x499da0, 0x7e5b88, 0x7e5ba0 and the four fake controls, and that fake controls are reported as zero.
P3 verify from the TSV with a single streaming pass the exact-token counts of those eight tokens, using boundary-aware matching, and compare with the card A report.
P4 verify from the PE that file offset 0x3e5b88 holds dword 0x499cc0 and 0x3e5ba0 holds dword 0x499da0, and that both are inside .rdata raw data; report any relocation entries the PE base relocation table lists for those two VAs.
P5 verify from the TSV that c706 dword ptr [esi], 0x7e5b88 occurs in exactly 58 rows and c706 dword ptr [esi], 0x7e5ba0 in exactly 52 rows, and that the body sets are disjoint.
P6 verify from the TSV the number of direct call operands whose exact operand equals each of the six installer entries 0x499cc0, 0x499ccd, 0x499da0, 0x499dad, 0x499e40, 0x499f20.
P7 verify that card B explicitly reports directly-called-start counts for the 58 family, 52 family and the 110-body control set, and that the control set is disjoint from both families.
P8 check the two verdict lines VERDICT_A and VERDICT_B exist, are one of H1, H2, H3, and are consistent with the numeric evidence printed in the same result.txt.
P9 report any discrepancy between a SUMMARY claim and its result.txt support, with the exact claim text quoted.
P10 report whether either evidence.py uses whole-text md.detail disassembly, launches gamemd.exe, or writes outside its own card directory; any such finding is FAIL.

Finish in one invocation and write the audit_out.txt with one PASS or FAIL line per check P1 through P10 plus a final AUDIT_VERDICT line. Do not iterate command by command.
