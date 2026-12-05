# R374 Card A — SUMMARY

## Verdict: **H2** (mixed / no-argument thunk pattern — not uniformly a freshly appended code VA)

All 12 invariants PASS; all positive controls PASS; all negative controls PASS; the off-by-one mapping control is rejected.

### Scope and counts
- Input: `_r373/cardB/result.json`; R373 literal `unknown` treated as the requested `unclassified` class.
- 37 unclassified sites (36 helper `0x7C978A` + 1 direct `0x7C970C` at `0x7C978E`), 4 `register_derived` sites, 1 direct `0x7C970C` call. The direct call is within the 37, so 41 distinct sites examined.
- Argument-shape classes over all 41: `push_imm` 39, `global_load` 1, `no_explicit_argument` 1.
- Among the 37 unclassified: `push_imm` 35, `global_load` 1, `no_explicit_argument` 1.
- Exact 32-byte shape dedup: 41 distinct shapes, 0 repeated five or more times. The shapes are address-specific, so no single repeated thunk byte pattern dominates.
- Register-derived sources: all 4 are `mov eax, 0x7FFF` (`b8ff7f0000`), origin = **immediate**, not stack slot or global.
- Concrete values decoded: 115; symbol crosscheck on 52 distinct values: scalar-name hits 52, vfunc members 12 (classes 988, vfunc values 9395).

### Strongest exact byte evidence
- Helper body at `0x7C978A`: `ff742404e879ffffff` — `push dword ptr [esp+4]`; the helper itself consumes a caller stack slot rather than establishing a code VA.
- Helper tail at `0x7CBEE4`: `ffd083c604ebed` (present).
- 32 of the 37 unclassified helper sites end with the exact post-call thunk shape `call 0x7C978A | pop ecx | ret`, e.g.:
  - `0x725306`: `e87f440a0059c3` followed by `pop ecx; ret`; preceding push `68 10537200` = `0x725310`.
  - `0x7B00DF`: `e8a696010059c3`; preceding push `68 f0007b00` = `0x7B00F0`.
  - `0x41CBBA` (register-derived): `e8cbcb3a0083c404`; source `b8ff7f0000` = `mov eax, 0x7FFF`.
- The direct `0x7C970C` site `0x7C978E` is inside the helper tail: `push dword ptr [esp+4]; call 0x7C970C; neg eax; sbb eax,eax; pop ecx` — it forwards an existing stack slot, not a newly established code VA.

### Why H2 rather than H1
H1 requires every unclassified site to supply a freshly established code VA through a bounded backward window. Instead:
- One site (`0x7C978E`) is the helper's own tail forwarding `[esp+4]`.
- One site (`0x7B01E9`) has **no explicit argument** in any byte-resynchronized start within the 512-byte cap (verified by exhaustive boundary search).
- One site (`0x6BA174`) has no push before the call; its immediate post-call `add esp,4` consumes a caller-supplied slot.
- Even the 35 `push_imm` cases are thunk-like (`call; pop ecx; ret` in 32 cases), and their pushed values are small code/data addresses (e.g. `0x725310`, `0x7B00F0`) or globals — consistent with callback registration but not proof of a newly appended code VA at every site.

The distinct calling convention/thunk pattern and the presence of no-explicit-argument sites match H2's distinguishing observation. H3 is not the overall verdict because capstone/PE mapping did reproduce the byte-level argument setup for 36 of 37 sites; only `0x7B01E9` remains boundary-inconclusive.

### Missing / inconclusive evidence
- `0x7B01E9`: no linear 512-byte start reaches the call; the argument source cannot be statically decoded under the card's bounded method. This is the only H3-residual site.
- No runtime values or object identity are claimed; absolute VA and RVA interpretations are reported separately in `result.json`.
- Absence from `symbols.json` is not treated as evidence against vtable/object-model status.

### Harness turns
Actual harness turn count for this card: **17** (1 budget/input inspection, 1 bucket extraction, 1 byte-window probe, 1 R373-control probe, 1 script write, 1 pre-run sanity check, 1 syntax fix, 1 constant fix, 1 first run + debug, 1 control-length fix, 1 successful run, 1 evidence analysis, 1 window-resync fix, 1 dedup fix, 1 final verification run, 1 summary write, 1 final artifact check).

### Artifacts
`verify_append_unclassified.py`, `evidence.py`, `evidence.txt`, `result.json`, `SUMMARY_A.md` under `_r374/cardA`. Nothing outside the card directory was modified.
