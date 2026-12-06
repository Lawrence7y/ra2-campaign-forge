# R345 Evidence Record

## Question and distinguishing observation

Q1: do the two indirect memory calls in the removal body 0x7d02be..0x7d038e resolve through the PE import table to named APIs, or is either IAT slot ambiguous or non-import data? Distinguishing observation: each target IAT RVA must map to exactly one import descriptor slot with a recoverable DLL name, API name and hint/name string.

Q2: among the four 0xb78b90 writer bodies, which have static E8/E9 callers and does any caller body write 0xb78b88, 0xb78b90 or 0xb78b98? Distinguishing observation: whole-corpus E8/E9 rel32 targets plus ret-bounded caller bodies with watched-global write classification.

## Receipts and integrity

- TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, physical lines 1392706, parsed rows 1392706, CR 0, parse failures 0.
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000, five sections, import descriptors parsed.
- No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit.

## Q1 Card A verdict H1

- 0x7e1290: RVA 0x3e1290, file offset 0x3e1290, section .rdata, KERNEL32.dll VirtualFree, hint 703 (0x02bf), hint/name RVA 0x79457e, raw hint bytes bf02, name bytes 5669727475616c46726565, thunk RVA 0x793310, raw thunk dword 7e457900, raw IAT dword f00c4100.
- 0x7e127c: RVA 0x3e127c, file offset 0x3e127c, section .rdata, KERNEL32.dll HeapFree, hint 415 (0x019f), hint/name RVA 0x79452e, raw hint bytes 9f01, name bytes 4865617046726565, thunk RVA 0x7932fc, raw thunk dword 2e457900, raw IAT dword 640c4100.
- Both target IAT RVAs match exactly one descriptor slot; fake RVAs 0x3e1291 and 0x3e127c+1 match zero slots.
- Body call sites: 0x7d02e2 ff1590127e00 call dword ptr [0x7e1290], 0x7d034f ff157c127e00 call dword ptr [0x7e127c]; PE and TSV bytes agree.
- Whole corpus has 10 rows referencing either IAT target: 0x7c9428, 0x7cf6f7, 0x7cf706, 0x7cfa27, 0x7cfaac, 0x7cfea9, 0x7d02e2, 0x7d034f, 0x7dce62, 0x7dce98.
- No runtime execution-order claim and no claim that either API is actually invoked at runtime.

## Q2 Card B verdict H2

- Writer body 0x7cf79c: E8/E9 callers 0, PE dword pointers 0, operand reference 1 at 0x7cf799 jne.
- Writer body 0x7cf7e8: E8 callers 3: 0x7c9406 e8dd630000, 0x7d0fd8 e80be8ffff, 0x7d101c e8c7e7ffff; PE dword pointers 0.
- Writer body 0x7cfb13: E8 callers 3: 0x7c9484 e88a660000, 0x7d0fb6 e858ebffff, 0x7d33ab e863c7ffff; PE dword pointers 0.
- Writer body 0x7d02be: E8/E9 callers 0, PE dword pointers 0, operand references 0.
- Distinct caller bodies: 0x7c93e8..0x7c9416, 0x7c946e..0x7c94bb, 0x7d0f45..0x7d107c shared by 0x7d0fb6/0x7d0fd8/0x7d101c, 0x7d3374..0x7d33fc. All have recoverable ret boundaries and zero references or writes to 0xb78b88, 0xb78b90 and 0xb78b98.
- No static pointer dword to any of the four entry addresses and no TSV lea loads of them.
- PE anchors at nine addresses agree with TSV bytes: 0x7d02e2, 0x7d034f, 0x7cf79c, 0x7cf7e8, 0x7cfb03, 0x7cfb13, 0x7cfe08, 0x7d02be, 0x7d0387.
- H2: caller-level static evidence cannot distinguish the reset path; any difference must reside in callee state or runtime control flow.

## Lead rule-D recomputation

- Script: /home/t628/projects/ra2-campaign-forge/_r345/lead_recompute.py.
- Output: /home/t628/projects/ra2-campaign-forge/_r345/lead_recompute.txt, final line ALL_LEAD_ASSERTIONS_PASS=True.
- The script independently recomputed hashes, section mapping, pefile import slot uniqueness and names, hint values, raw IAT dwords, ten IAT operand rows, all E8/E9 caller lists, operand counts, raw dword pointer zero counts and nine PE/TSV anchors.
- Corrections during recompute were confined to the lead script: pefile field name struct_table, mnemonic column position, fake-address control semantics and instruction-level TSV anchor bytes. Final script passed after correction.
- Scheduled tasks: 2126 requested 80 turns, actual 20, succeeded, no OVERTIME; 2127 requested 80 turns, actual 22, succeeded but wait log records OVERTIME 8.77 min versus 8.0 min budget. Both were free HY4 executor cards. Records preserved in _r345/wait_2126_2127.log.

## Artifacts

- _r345/cardA/evidence.py, _r345/cardA/result.txt, _r345/cardA/SUMMARY_A.md.
- _r345/cardB/evidence.py, _r345/cardB/result.txt, _r345/cardB/SUMMARY_B.md.
- _r345/lead_recompute.py, _r345/lead_recompute.txt, _r345/EVIDENCE_R345.md.
- All evidence summaries are LF only with zero CR and zero backticks.
