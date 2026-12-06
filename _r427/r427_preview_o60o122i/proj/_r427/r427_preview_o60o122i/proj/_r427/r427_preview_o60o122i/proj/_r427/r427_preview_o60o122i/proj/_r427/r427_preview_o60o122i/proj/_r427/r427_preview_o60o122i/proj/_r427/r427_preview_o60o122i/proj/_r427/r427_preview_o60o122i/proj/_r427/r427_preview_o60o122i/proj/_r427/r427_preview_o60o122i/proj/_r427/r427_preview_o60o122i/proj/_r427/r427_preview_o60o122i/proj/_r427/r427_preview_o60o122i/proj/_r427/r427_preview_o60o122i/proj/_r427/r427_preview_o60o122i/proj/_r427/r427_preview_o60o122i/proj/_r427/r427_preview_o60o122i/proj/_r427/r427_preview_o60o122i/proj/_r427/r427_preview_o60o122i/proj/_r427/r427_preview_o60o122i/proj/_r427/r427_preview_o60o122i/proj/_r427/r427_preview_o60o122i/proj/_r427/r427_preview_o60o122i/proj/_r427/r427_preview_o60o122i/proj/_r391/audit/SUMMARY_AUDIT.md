# S391 R391 Audit — Independent Verification Summary

- **Role**: audit (family=hy4, provider=magpie-anthropic, model=work/cn:hy4flash-free)
- **Target**: `ra2bench/gamemd.exe`, SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (recomputed)
- **Actual harness turns**: **13** (requested budget 65)
- **Method**: single bounded Python pass; `disasm_lite` (detail OFF) for the full `.text` scan, `detail=True` only on 256-byte call windows / hit instructions; no `gamemd.exe` launch, no whole-text `detail=True`.
- **Artifacts** (all under `_r391/audit/`): `verify.py`, `result.json`, `evidence.txt`, `SUMMARY_AUDIT.md`

## Results

| Claim | Verdict |
|---|---|
| A: all nine call sites (call bytes, signed rel32, target, H2) | **CONFIRMED** (9/9) |
| B: dword census, four `cmp [0x87c2a4],1` READs, bounded scan, H2 | **CONFIRMED** |
| All 27 controls | **CONFIRMED** |
| Findings | **0** |

### Claim set A — recomputed from raw bytes

| Caller | Call bytes (5) | Signed rel32 | Recomputed target | Claimed target | Arg setup ≤32B before | Terminator between | Verdict |
|---|---|---|---|---|---|---|---|
| `0x7d5647` | `e8783e0000` | 15992 | `0x7d94c4` | `0x7d94c4` | 3 | `leave` @`0x7d5717` | CONFIRMED |
| `0x7d2a9e` | `e8056c0000` | 27653 | `0x7d96a8` | `0x7d96a8` | 5 | `ret` @`0x7d2ab8` | CONFIRMED |
| `0x7d3101` | `e8a2650000` | 26018 | `0x7d96a8` | `0x7d96a8` | 3 | `ret` @`0x7d3163` | CONFIRMED |
| `0x7d7662` | `e841200000` | 8257 | `0x7d96a8` | `0x7d96a8` | 5 | `ret` @`0x7d7684` | CONFIRMED |
| `0x7d2aac` | `e8566c0000` | 27734 | `0x7d9707` | `0x7d9707` | 5 | `ret` @`0x7d2ab8` | CONFIRMED |
| `0x7d3148` | `e8ba650000` | 26042 | `0x7d9707` | `0x7d9707` | 4 | `ret` @`0x7d3163` | CONFIRMED |
| `0x7d570c` | `e8f63f0000` | 16374 | `0x7d9707` | `0x7d9707` | 3 | `leave` @`0x7d5717` | CONFIRMED |
| `0x7d7678` | `e88a200000` | 8330 | `0x7d9707` | `0x7d9707` | 7 | `ret` @`0x7d7684` | CONFIRMED |
| `0x7d969a` | `e868000000` | 104 | `0x7d9707` | `0x7d9707` | 5 | `ret` @`0x7d96a7` | CONFIRMED |

**Alignment note (auditor-side, not an executor defect):** the first pass used a 256-byte window starting at `call-128`. For `0x7d3148` that start landed mid-instruction, so the linear decode swallowed the `push ebx` (`53`) at `0x7d3147` and produced a transient `DISPUTED`. A backward alignment sweep showed `call-255` reaches the call exactly for all nine sites; re-running with an alignment-robust window start confirmed H2 at `0x7d3148`. This is recorded for transparency; the final `result.json` contains zero findings.

### Claim set B — recomputed from raw bytes

- Raw dword census of `0x87c2a4` (`a4c28700`): exactly **4** occurrences at `0x3d5f08`, `0x3d5f79`, `0x3d94f3`, `0x3d9576`.
- Instruction starts = dword offset − 2: `0x7d5f06`, `0x7d5f77`, `0x7d94f1`, `0x7d9574`; all four decode `cmp dword ptr [0x87c2a4], 1` → **READ**.
- Instruction-start bytes16 confirmed exactly as the card requires:
  - `0x7d5f06`: `833da4c2870001752168fc000000e818`
  - `0x7d5f77`: `833da4c28700010f84d700000081fafc`
  - `0x7d94f1`: `833da4c2870001538b5c2414751e83e9`
  - `0x7d9574`: `833da4c2870001751f33c02bc8741049`
- Full `.text` disasm_lite scan in 64KB chunks: 1,150,117 instructions, exactly **4** hits mentioning `0x87c2a4` (the four READs), **0** immediate loads of `0x87c2a4` into a register → **H2 CONFIRMED** (no statically locatable indirect write path).
- Execution-card bytes16 internal inconsistency: confirmed — 3 of 4 literals in the card were written at the *dword offset* VA rather than the instruction-start VA; `MISMATCH_RECORDED` present, no verdict fabricated from them.

### Controls

- SHA-256, ImageBase `0x400000`, `.text`/`.rdata`/`.data` VA+raw+rsize: all match.
- `0xdeadbeef`: unmapped, 0 raw dword occurrences.
- `0x87c2a4 + 0x10000 = 0x88c2a4`: 0 raw dword occurrences.
- Fabricated symbol `__R391_FABRICATED_SYMBOL_NO_SUCH_ENTRY_9f3c__`: 0 hits in `out/reverse/symbols.json`.
- Honest exception confirmed and isolated: `0x7d2aac + 0x10000 = 0x7e2aac` → bytes `7005`, `jo 0x7e2ab3`; all other eight shifted call VAs are non-branch. A blanket non-branch assertion over all nine shifted VAs is therefore false, exactly as the card notes.

## Constraints observed

- Wrote only under `_r391/audit/`; no edits to baselines, gates, FACT_INDEX, execution cards, R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE.
- No `gamemd.exe` launch, no `kill`/`pkill` patterns, streaming bounded decode only.
