# R331-A Summary

## Deliverables

- _r331/cardA/evidence.py - one Python script, one pass over the 1,392,706-row TSV, bounded PE reads only
- _r331/cardA/result.txt - 378 lines, no CR, no backticks
- _r331/cardA/SUMMARY_A.md - this file

## Integrity

- corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches expected)
- corpus rows: 1392706 (matches expected, addresses monotonic)
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches expected)
- positive controls: exact rows found for vptr-like store, allocator indirect call, R330 call sites and return anchors
- fake-address negative controls: 0 rows for all five fake addresses

## Key findings

- 0x7d140b: strict ret-bounded body 0x7d140b..0x7d1470 (37 rows); 18 whole-corpus direct call sites; 3 direct calls and 5 indirect calls in body; one register-indirect write and one immediate-displacement field write; zero vptr-like writes in its own body; 5 call sites immediately move eax into a register, 0 immediately test eax; verdict H2 resource-allocation helper (lookup/allocation-on-miss/initialize-on-success path; vptr-like store decoded only in callee 0x7d13f8, so H1 for the target itself is not claimed).
- 0x7c9430: strict ret-bounded body 0x7c9430..0x7c9440 (5 rows); 54 whole-corpus direct call sites; 1 direct call, 0 indirect calls, 0 writes and 0 vptr-like writes in body; 16 call sites immediately move eax into a register, 7 immediately test eax; verdict H2 resource-allocation helper based on decoded callee chain 0x7c9442 -> 0x7c946e, which has size alignment and the three-argument indirect call through [0x7e1278], with retry callback [0xb782c8] in 0x7d06e8.
- PE raw32 anchors at all nine requested addresses matched decoded TSV bytes; RVA/file-offset values were resolved with pefile and are recorded individually in result.txt.

## Budget

- requested turns: 80
- actual harness turns: not exposed as a counter in this session (no HARNESS_TURN_* variable available)
- OVERTIME: none; delivered well inside the requested budget
- runtime: no gamemd.exe launch, no Win32/DirectDraw injection, no whole-text detail disassembly
