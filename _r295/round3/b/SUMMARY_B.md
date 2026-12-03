# R295 round3 card B — summary

## Hypotheses

- **H1**: the six direct E8 callers of `0x5d7590` sit inside one common function (a dispatcher).
- **H2**: they sit in six distinct functions / a small number of distinct functions (distinct semantic callers).

## Verdict

**H1 — one common enclosing function.** All six callers share the function start `0x5d7cd7` and function end `0x5d7e49` (`c3`), i.e. cluster count = **1**. The fixed 44-byte (`0x2c`) stride and the repeating helper-call pattern are consistent with an unrolled sequence inside a single dispatcher.

## Exact numbers

- Integrity: PE sha256 `73201cc…7476` MATCH; corpus sha256 `3677ef4c…55bd6e` MATCH; corpus lines `1,392,706` MATCH; indexed VAs `1,392,706` with 0 duplicates.
- Edges: E8 total `68,245`, E9 total `3,293`; E8 edges to `0x5d7590` = **6**, E9 edges to `0x5d7590` = **0**; all six decoded targets exist as exact corpus VAs.
- Callers (VA / line / bytes / decoded target): `0x5d7d5a`/666034/`e831f8ffff`, `0x5d7d86`/666043/`e805f8ffff`, `0x5d7db2`/666052/`e8d9f7ffff`, `0x5d7dde`/666061/`e8adf7ffff`, `0x5d7e0a`/666070/`e881f7ffff`, `0x5d7e36`/666079/`e855f7ffff` — all → `0x5d7590`.
- Enclosing function: previous ret boundary `0x5d7cd6` (line 665987); start `0x5d7cd7` (line 665988); end `0x5d7e49` (line 666085, bytes `c3`). Backward distances in lines: 47, 56, 65, 74, 83, 92.
- Clusters by function start: **1** (`0x5d7cd7` holds all six callers).
- Byte deltas between consecutive callers: **44, 44, 44, 44, 44** (`0x2c` each).
- 12-line windows: normalized signatures are NOT byte-identical across all six (`SIGNATURES_IDENTICAL_MODULO_STRIDE=False`, first divergence at caller index 1) because the first window includes a loop tail (`mov/push/call/inc/jmp` epilogue) while the remaining five share an identical normalized signature: `lea REG,[REG+IMM]; lea REG,[REG+IMM]; call IMM; lea REG,[REG+IMM]; call IMM; lea REG,[REG+IMM]; mov dword ptr [REG+IMM],IMM; push IMM; call IMM; lea REG,[REG+IMM]; lea REG,[REG+IMM]; call IMM`. Raw masked windows likewise differ globally but repeat with fixed stride for callers 2–6 (only immediate slots and stack offsets change: `0x830bf4/0x830bec/0x830be4/0x830bd8/0x830bcc`, `0x7eeeb0/…/0x7eee80`, `esp+0x10/0x14/0x18/0x1c/0x20`). This is an unrolled sequence with a fixed stride, not six unrelated semantic call sites.
- Calls inside the single enclosing function: **21** E8 calls with repeating target pattern `0x7b4630, 0x5d7590, 0x7b46f0` ×5 plus prologue calls `0x5d86d0, 0x7c978a, 0x5d5ac0`; all 21 targets cross-check as exact corpus VAs. `ALL_FUNCTIONS_SAME_E8_TARGET_SET=True`.
- Controls: P1 (entry line 665507 + PE first 8 bytes `81ec140100005356` match), P2 (known caller decodes), P3 (fabricated caller absent), N1 (fabricated target has 0 edges), N2 (fabricated start has 0 callers), S1 (6 E8 / 0 E9 + integrity) — all **PASS**; script exit code 0.
- Resource discipline: corpus-only linear scan, no `capstone.detail=True` over `.text`; 180 s timeout; no orphan processes.

## Artifacts

- `_r295/round3/b/cardB.py` — single-run script.
- `_r295/round3/b/cardB.txt` — full LF-only stdout, 137 lines, sha256 `74ec085f2b92428963d969affdabfa8da47dacd197e68a944df7d717b33a0d2a`, ends with `DONE-B VERDICT=H1`.
