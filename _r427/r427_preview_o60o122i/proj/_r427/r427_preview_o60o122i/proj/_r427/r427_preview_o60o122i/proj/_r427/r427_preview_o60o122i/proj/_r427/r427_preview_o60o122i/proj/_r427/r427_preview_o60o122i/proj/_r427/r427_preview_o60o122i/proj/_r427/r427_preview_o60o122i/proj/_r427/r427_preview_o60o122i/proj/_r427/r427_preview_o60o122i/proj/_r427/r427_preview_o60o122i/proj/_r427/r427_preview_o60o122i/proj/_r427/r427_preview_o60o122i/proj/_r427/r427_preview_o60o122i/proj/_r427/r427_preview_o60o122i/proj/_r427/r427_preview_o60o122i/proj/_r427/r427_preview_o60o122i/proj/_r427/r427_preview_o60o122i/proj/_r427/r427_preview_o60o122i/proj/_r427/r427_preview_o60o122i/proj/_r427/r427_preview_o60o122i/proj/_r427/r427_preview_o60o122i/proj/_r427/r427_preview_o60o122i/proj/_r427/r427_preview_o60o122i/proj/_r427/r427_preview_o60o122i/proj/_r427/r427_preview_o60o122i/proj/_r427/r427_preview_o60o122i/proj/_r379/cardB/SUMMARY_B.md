# R379 Card B summary

- Harness turns used: 19
- Verdict: **H1** — bounded critical-section array (H1), with sparse file-image preload and lazy per-index initialization.
- File hash: PASS (`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`).
- Section mapping: PASS; `.data` raw ends at `0x87e000`; 0xb78238/0xb78268/0xb78280 are BSS-only (no file offset).
- 40-dword dump at `0x87c2a8`: nonzero indices **1 -> 0xb78238, 9 -> 0xb78268, 13 -> 0xb78280, 17 -> 0xb78250**; all other file-image slots are zero.
- Helper `0x7cda56`: `mov eax,[ebp+8]; push dword ptr [eax*4+0x87c2a8]; call dword ptr [0x7e11ec]`; IAT `0x7e11ec` = KERNEL32.dll!LeaveCriticalSection (unique).
- Initialization: lazy initializer `0x7cd9f5` tests slot zero, allocates **0x18 bytes** via `0x7c9430`, calls `0x7e11f4` InitializeCriticalSection, then writes the pointer into the slot at `0x7cda38`. `0x7cd960` calls InitializeCriticalSection on slots 17/13/9/1; `0x7cd989` calls DeleteCriticalSection and frees pointers in a loop bounded by `cmp esi,0x87c368` (48 dwords).
- CRITICAL_SECTION identification comes from these static init/teardown imports and the 0x18-byte allocation, not from runtime memory.
- No numeric index upper bound is decoded in the helper or in the 71 caller windows; a constant table bound `0x87c368` exists in teardown, and caller `0x7cb468` checks constant address `0x87c1b0` before deriving its pushed index.
- Slot pointer values have **zero** `.text` immediate/disp32 occurrences; their only raw occurrences are the three `.data` slot dwords themselves.
- Detail-verified address references: 17 raw candidates, 17 verified, 11 read/write, 0 rejected.
- Direct callers of `0x7cda56`: 71 detail-confirmed E8 xrefs; lazy-init callers of `0x7cd9f5`: 55.
- Positive controls: SHA, image base, section ranges, all byte controls, BSS-only proof, import resolution — PASS.
- Negative controls: +0x10000 rejection, 0xdeadbeef unmapped, fabricated symbol zero hits, detail-verification gate, mid-instruction rejection — PASS.
- Invariants: 19/19 PASS.
- Runtime values: none claimed; all statements are static.
- Outputs: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r379/cardB` only.
