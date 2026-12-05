# S375 R375 Card A - SUMMARY

- Verdict: **H2** - No stable global is passed: arg1 is caller-local for the first two sites and inline 0 for the last two, while arg3 -- the slot tested at 0x7cbe3e and branched on at 0x7cbe54 -- is an inline 0/0/1/1; shared data-absolute-address count is 0.
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Boundary sweep: anchor `0x7cbd00`, 8 `ret` instructions, no invalid opcodes
- Positive controls: call_7cbde4_bytes=PASS, call_7cbdf5_bytes=PASS, call_7cbe04_bytes=PASS, call_7cbe13_bytes=PASS, callee_exact_address_decode=PASS
- Negative controls: mid_instruction_0x7cbde5=PASS, unmapped_0xdeadbeef=PASS, fabricated_symbol_zero_hits=PASS
- All 19 invariants PASS: True
- Actual harness (tool-call) turn count: 10

## Argument instruction per site (cdecl push order: arg3, arg2, arg1)
- `0x7cbde4`:
  - arg1 @ `0x7cbde0` bytes `ff74240c` `push dword ptr [esp + 0xc]` kind=stack_local
  - arg2 @ `0x7cbdde` bytes `6a00` `push 0` kind=inline_immediate
  - arg3 @ `0x7cbddc` bytes `6a00` `push 0` kind=inline_immediate
- `0x7cbdf5`:
  - arg1 @ `0x7cbdf1` bytes `ff74240c` `push dword ptr [esp + 0xc]` kind=stack_local
  - arg2 @ `0x7cbdef` bytes `6a01` `push 1` kind=inline_immediate
  - arg3 @ `0x7cbded` bytes `6a00` `push 0` kind=inline_immediate
- `0x7cbe04`:
  - arg1 @ `0x7cbe02` bytes `6a00` `push 0` kind=inline_immediate
  - arg2 @ `0x7cbe00` bytes `6a00` `push 0` kind=inline_immediate
  - arg3 @ `0x7cbdfe` bytes `6a01` `push 1` kind=inline_immediate
- `0x7cbe13`:
  - arg1 @ `0x7cbe11` bytes `6a00` `push 0` kind=inline_immediate
  - arg2 @ `0x7cbe0f` bytes `6a01` `push 1` kind=inline_immediate
  - arg3 @ `0x7cbe0d` bytes `6a01` `push 1` kind=inline_immediate

- Shared data absolute address count: 0 ([])
- Callee first argument use: `push dword ptr [esp + 8]` (arg2)
- Callee test: `cmp dword ptr [esp + 0xc], 0` (arg3); following branch: `0x7cbe54`
- Cross-check `_r373/lead/lead_recompute.txt`: requested path absent; no matching owner rows in available recompute files; not treated as proof
- Artifacts: `_r375/cardA/result.json`, `_r375/cardA/evidence.txt`, `_r375/cardA/SUMMARY_A.md`, `_r375/cardA/collect.py`
