# R327W Static Main Attack Evidence

Round: R323 (R327W sub-round), date 2026-12-05.
Question: for the 16 exact dest-to-base vtable matches reported in R326V, do the 9 strict store-before-load spans establish construction-to-dispatch chains, and do the 7 load-before-store spans read a prior vtable value.

## Verdicts
A (strict spans): H1. Four distinct strict spans survive all three static tests: store 0x59aa1f with load 0x59aaa2 and calls 0x59aaaf or 0x59ac02, and store 0x70960d with load 0x7096d7 and calls 0x7096e4 or 0x70975d. Five spans are defeated by an intervening unconditional jump or a same-slot overwrite.
B (loose spans): H2. All seven load-before-store pairs have a nearest prior same-slot write that is not one of the eight vtable constants; zero are PRIOR_VTABLE, seven are PRIOR_OTHER.

## Authoritative source
R326V cardB/result.txt lines 545 through 560 hold the 16 exact matches. Card A's prompt had a wrong pair list and Card B's prompt used an order-based seven-pair list; lead recomputation discarded both prompt lists and re-derived strict store-before-load and loose load-before-store sets from the authoritative R326V lines by address comparison.

## Card A strict store-before-load recomputation
Nine strict matches, decoded from PE bytes at VA minus 0x400000. For each span, same-slot overwrites, ret rows, unconditional jmp rows between store and load, and whether the loaded base register is the indirect call target were checked.

Survive:
- store 0x59aa1f bytes c7442454784e7e00, load 0x59aaa2 bytes 8b542454, call 0x59aaaf bytes ff5208, dest dword ptr [esp + 0x54], base edx. Overwrites 0, ret 0, jmp 0, base is call target.
- store 0x59aa1f bytes c7442454784e7e00, load 0x59aaa2 bytes 8b542454, call 0x59ac02 bytes ff5208, same dest and base. Overwrites 0, ret 0, jmp 0, base is call target.
- store 0x70960d bytes c7442418784e7e00, load 0x7096d7 bytes 8b542418, call 0x7096e4 bytes ff5208, dest dword ptr [esp + 0x18], base edx. Overwrites 0, ret 0, jmp 0, base is call target.
- store 0x70960d bytes c7442418784e7e00, load 0x7096d7 bytes 8b542418, call 0x70975d bytes ff92c8030000, same dest and base. Overwrites 0, ret 0, jmp 0, base is call target.

Defeated:
- store 0x58e16c, load 0x58e24f, call 0x58e25c: unconditional jmp 0x58e1e6 bytes e90e010000 between store and load.
- store 0x58e16c, load 0x58e24f, call 0x58e4a3: same jmp 0x58e1e6.
- store 0x58f0e8, load 0x58f231, call 0x58f23a: unconditional jmp 0x58f0fc bytes eb02 between store and load.
- store 0x66a9d6, load 0x66b55e, call 0x66b560: same-slot overwrites at 0x66a9dc, 0x66af05 and 0x66af0b, plus six unconditional jmps.
- store 0x66af05, load 0x66b55e, call 0x66b560: same-slot overwrite at 0x66af0b, plus six unconditional jmps.

## Card B load-before-store recomputation
Seven loose matches, nearest prior same-slot write decoded from PE bytes:
- pairs for store 0x58e16c with loads 0x58df15 and calls 0x58df22, 0x58e0ac and 0x58e25c: prior 0x58dd98 bytes c744241490387e00 mov dword ptr [esp + 0x14], 0x7e3890, class PRIOR_OTHER (0x7e3890 is not one of the eight vtable constants).
- pairs for store 0x5e52dc with load 0x5e529d and calls 0x5e541d, 0x5e544c and 0x5e57eb: prior 0x5e526c bytes 896c247c mov dword ptr [esp + 0x7c], ebp, class PRIOR_OTHER.
Counts: PRIOR_VTABLE 0, PRIOR_OTHER 7, NONE 0. Control C2 store 0x70960d to load 0x7096d7 has nearest prior write 0x70960d itself, class PRIOR_VTABLE, showing the classifier detects a real prior vtable store when present; C2 is store-before-load and is excluded from the seven.

## Provenance and independent recomputation
- Free HY4 executor task 1992, card A, work/cn:hy4flash-free, 80 requested, 30 turns, 4.05 min, no OVERTIME. Card A summary verdict H1, but its per-pair numbering used the erroneous prompt list; lead discarded that numbering.
- Free HY4 executor task 1993, card B, work/cn:hy4flash-free, 80 requested, 30 turns, 3.90 min, no OVERTIME. Card B summary verdict H2 with counts PRIOR_VTABLE 0, PRIOR_OTHER 7, NONE 0, matching lead recomputation.
- Lead script _r327w/lead_verify.py independently parsed the 16 authoritative R326V lines, streamed the TSV once, decoded raw PE bytes and recomputed both verdicts. Output in _r327w/lead_verify.out.
- Lead recomputation controls: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS; TSV rows 1392706 PASS; 27 PE anchors checked with zero failures; fake vtable 0x7eafd had zero exact-token hits in the source evidence; executor artifacts zero CR and zero backticks.
- Lead initially failed three times during parser debugging: pipe delimiter instead of tab, regex field order, and a format-string error. Each was corrected and the full verification rerun. No claimed result was accepted from a failed run.

## Scope limits
Static decoded-byte and operand evidence only. No gamemd.exe launch, no runtime execution, no object identity claim, no whole-text detail disassembly, no gate or FACT_INDEX edit. The four surviving spans are static construction-to-dispatch candidates: they do not prove runtime ordering or that each store executes before its load. F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent. The 86.19 historical value is untouched.
