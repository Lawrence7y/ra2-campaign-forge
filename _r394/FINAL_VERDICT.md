# R394 FINAL_VERDICT

## Question and distinguishing observations
- Q1: Does `0x7c9430` really reach an underlying allocator, and is the chain from R393 byte-proven? Distinguishing observation: decoded direct call edges from `0x7c9430` to `0x7c9442` and onward to a primitive with visible bytes, versus an unrelated body.
- Q2: Is the `0xb78a80` table bounded by the global `0xb78b80` count with a static expansion path? Distinguishing observation: a decoded `cmp` whose operand is `[0xb78b80]`, a guarding conditional jump, and static WRITE sites to the count.

## Verdicts (all static, no runtime inference)
- Card A core: H1 CONFIRMED. `0x7c9430 e8 03 00 00 00` calls `0x7c9442`; `0x7c9442 e8 82 72 00 00` calls `0x7d06e8`; `0x7d06e8` is `a1 c8 82 b7 00 mov eax,[0xb782c8]` then `ff d0 call eax`, a global indirect callback thunk. No IAT HeapAlloc/HeapCreate name is involved in this chain. The `0x480` argument is forwarded, not consumed inside `0x7c9430`.
- Card A numeric subclaim: REFUTED. Card A reported 11 direct callers of `0x7c9430`; byte-wise resynchronization scan finds 54. Its 16-byte-overlap/VA-dedup method silently truncates at undecodable bytes.
- Card B core: H1 CONFIRMED. `0x7d95c3 cmp eax,[0xb78b80]` / `0x7d95c9 jae 0x7d95ea` and `0x7d94c9 cmp ecx,[0xb78b80]` / `0x7d94d0 jae 0x7d9527` bound table access. Three count WRITEs: `0x7d318c mov [0xb78b80],0x20`, `0x7d3210 add [0xb78b80],0x20`, `0x7d9475 add [0xb78b80],0x20`.
- Card B numeric and control subclaims: REFUTED. Its 1,125,407 instruction count is a truncated scan; resync finds 1,394,300. Its claim that the card control bytes for `0x7d94c4` were mis-transcribed is contradicted by the file bytes, which exactly match the card text: `8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1`.

## Independent recomputation (lead session)
- `_r394/lead/lead_recompute.json`: 54/54 PASS (PE map, 10 control literals, chain edges, three 0x480 sites, cmp/guard bytes, three count writes, four raw dword censuses, negative controls, disputed byte resolution).
- `_r394/lead/lead_resync_scan.json`: skipdata byte-wise resync independently reproduces audit B4: 1,394,300 instructions, 54 direct callers, 38/21 operand references.
- Task IDs: A=2297 (6 harness turns, self-reported 4), B=2298 (18 harness turns, self-reported 13), Audit=2299 (16 harness turns, self-reported 15), all HY4-free, no OVERTIME.
- Audit artifacts were written by the auditor under `lead/next_re_20261117_r14/_r394/audit/`; the lead copied them to `_r394/audit/` for the round artifact tree. No baseline, gate or FACT_INDEX was modified.

## Boundaries
No gamemd.exe launch, no whole-text detail=True, no runtime inference, no meta-audit, no dead-line topics. No orphan processes.
