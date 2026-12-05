# R323 Static Main Attack Evidence

Round: R323, date 2026-12-05.
Question: are the two surviving vtable stores at 0x59aa1f and 0x70960d traceable to construction, and do the four surviving indirect calls use a consistent this-convention dispatch?

## Verdicts

A (provenance): H1. Body B at 0x709576 to 0x70960d is ENTRY_PATH_VPTR: one exact write to dword ptr [esp+0x18], literal 0x7e4e78, no unconditional jump from function entry to the store, lea ecx object pointer setup, and a call to 0x477be0 whose body writes literal vtable 0x7e4db8 to [esi]. Body A at 0x59a8f0 to 0x59aa1f is TEMPORARY_LOCAL under the strict card rule because three unconditional jumps occur from entry to store, although none skips the store and the same object-pointer and constructor evidence is present.

B (call audit): H1. All four call sites are THIS_DISPATCH. At 0x59aaaf and 0x7096e4, edx is loaded from the vtable slot and ecx is set with lea ecx, [esp+slot]. At 0x59ac02 and 0x70975d, edx is loaded from [esi] and [edi] respectively and ecx is set with mov ecx, esi or edi. No site has edx pushed or stored as an argument, and no direct call occurs in the 20-instruction windows.

## Authoritative evidence

Two free HY4 executor cards were dispatched with 80 requested turns and recovered in-session:
- task 1996, card A, work/cn:hy4flash-free, 15 turns, 4.55 min, no OVERTIME. Result: _r323/cardA/result.txt, script _r323/cardA/evidence.py.
- task 1997, card B, work/cn:hy4flash-free, 14 turns, 2.90 min, no OVERTIME. Result: _r323/cardB/result.txt, script _r323/cardB/evidence.py, summary _r323/cardB/SUMMARY_B.md.

Card A produced a current result.txt but did not overwrite the stale _r323/cardA/SUMMARY_A.md from an older unrelated 0x87cb98 task. The stale summary is not evidence for this round and is explicitly excluded.

## Lead rule-D recomputation

Lead script _r323/lead/ruleD_recompute.py independently streamed the TSV, decoded PE bytes at VA minus 0x400000, and recomputed both verdicts. Output: _r323/lead/ruleD_recompute.out and stdout mirror.

Controls:
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS.
- TSV rows 1392706 PASS.
- Store anchors 0x59aa1f bytes c7442454784e7e00 and 0x70960d bytes c7442418784e7e00 match PE.
- Call anchors 0x59aaaf ff5208, 0x59ac02 ff5208, 0x7096e4 ff5208 and 0x70975d ff92c8030000 match PE.
- A body counts: body A exact 1, literal 2, calls 5, jmp 3, skip 0, ret 0, obj_lea_ecx 2, ctor true; body B exact 1, literal 1, calls 2, jmp 0, skip 0, ret 0, obj_lea_ecx 3, ctor true.
- Call counts: nearest ecx writes 0x59aaab, 0x59ac00, 0x7096e0 and 0x70975b; pushes 2/2/2/1; direct calls 0; ret-jmp 0; edx-as-argument 0; THIS_DISPATCH 4.
- Result and summary LF checks: cardA result CR 0 backtick 0, cardB result CR 0 backtick 0, SUMMARY_B CR 0 backtick 0. Stale SUMMARY_A CR 0 backtick 0 but unrelated.
- Lead found and fixed five parser errors before accepting results: missing constructor and call anchors, row-ordered window construction, capstone operand constants, store-self inclusion, and normalized slot string comparison. All were rerun to completion.

## Scope limits

Static byte-level evidence only. No gamemd.exe launch, no runtime object identity claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no dynamic sampling. The body B vptr and four this-convention call sites are static construction-to-dispatch candidates; runtime execution order is not claimed. F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent, and the 86.19 historical value is untouched.
