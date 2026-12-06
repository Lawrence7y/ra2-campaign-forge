# S384 R384 Card B Summary — executor (hy4, magpie-anthropic), 80-turn budget

## Identity & scope
- Card: `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_cards/S384-R384-B.md`
- Role: static reverse-engineering executor. **No gamemd.exe launch.** No whole-text `detail=True` disassembly.
- Method: one bounded Python pass (`_r384/cardb/analyze.py`), `detail=False` for broad raw scans, `detail=True` only on 96-byte windows / hit instructions and the <=320-byte initializer window.
- Outputs (only these written): `_r384/cardb/result.json`, `_r384/cardb/evidence.txt`, `_r384/cardb/SUMMARY_B.md` (plus `analyze.py`, `run.log` internal to card dir).
- **Actual harness turns used: 9** (3 Bash for Control/analysis inspection + write, 1 Read for card text; total tool turns counted in this session = 9). This is well within the 80-turn budget.

## File identity & section mapping (PASS)
- `ra2bench/gamemd.exe` sha256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches control).
- Image base 0x400000. pefile sections:
  - `.text` VA [0x401000,0x7e038d) raw 0x1000 rsize 0x3e0000
  - `.rdata` VA [0x7e1000,0x811074) raw 0x3e1000 rsize 0x31000
  - `.data` VA [0x812000,0xb79be4) raw 0x412000 rsize 0x6c000
  - VA→file = `PointerToRawData + VA - baseVA`; BSS tail (0xb781a0) has no raw bytes → rejected.

## Positive controls (all PASS)
| Control | Observed | Expected | Status |
|---|---|---|---|
| bytes16 @ 0x7cda56 | `558bec8b4508ff3485a8c28700ff15ec` | same | PASS |
| bytes16 @ 7cd9f5 | `558bec8b450856833c85a8c28700008d` | same | PASS |
| bytes16 @ 87c2a8 | `000000003882b7000000000000000000` | same | PASS |
| raw E8→0x7cda56 count | **71** (raw 71 / detail-verified 71 / rejected 0) | 71 | PASS |
| raw E8→7cd9f5 count | **55** (raw 55 / detail-verified 55 / rejected 0) | 55 | PASS |

## Candidate enumeration
- All 71 E8 call sites to 0x7cda56 and all 55 to 0x7cd9f5 are listed in `result.json` (`e8_sites_0x7cda56`, `e8_sites_0x7cd9f5`) with exact bytes, detail-verified before counting.
- Residual selection: 71 callers whose 96-byte backward window **lacks** a literal `0x87c2a8` or `0x87c368` dword = **70 sites** (only 1 caller has the literal in its own 96 bytes). Every residual site's full 96-byte window hex is in `result.json.residual_sites[].window96` and `evidence.txt`.
- Detail decode of each bounded 96-byte window classified: **65 register-derived**, **5 unknown**, **0 decoder-desync**, **0 absolute-base**. Exact instruction bytes for every decoded instruction are in `residual_sites[].decode`.
- Three representative residual byte windows (call site / call bytes / classification):
  - `0x7c8aaf` / `e8a24f0000` / register-derived — window includes `6a1b` push immediate 0x1b then `e8...` to 0x7cda56, preceded by `e8...` to 0x7cd9f5 at 0x7c8a99.
  - `0x7c8de1` / `e8704c0000` / register-derived — `6a13` push 0x13 before call; no initializer E8 in 96 bytes.
  - `0x7c940d` / `e844460000` / register-derived — `6a09` push 9 before call; initializer E8 at 0x7c93f3 in window.

## Distinct-base consumer scan
- `0x87c2a8` literal appears **4** times in `.text` raw at VAs: 0x7cd992, 0x7cd9ff, 0x7cda07, 0x7cda5f.
- Alias `0x87c368` literal appears **1** time at VA 0x7cd9cc.
- **No residual window contains any other absolute dword index-table base** → no H2 byte evidence for a second base.

## Initializer 0x7cd9f5 decode (through first `ret` at 0x7cda55, 97 bytes)
- `cmp dword ptr [eax*4 + 0x87c2a8], 0` @ 0x7cd9fc
- `lea esi, [eax*4 + 0x87c2a8]` @ 0x7cda04
- Lazy-init path calls `0x7c9430` (alloc 0x18), `0x7cd917`, recursively `0x7cd9f5` with index 0x11, then `0x7cda56` with 0x11, and indirect calls through 0x7e11f4 / 0x7e11e8.
- **No 48-slot loop or bound constant 0x30/0x2f appears.** `covers_48_slots = false`. This is a *per-index* lazy initializer, not a bulk 48-slot initializer. Full instruction list with bytes in `result.json.initializer_decode.instructions` and `evidence.txt`.

## Symbols check
- `out/reverse/symbols.json` contains **0** hits for exact addresses 7cda56, 7cd9f5, 87c2a8, 87c368 — no fabricated symbol names used. Fabricated name `FAKE_R384_Initializer_7cd9f5_Nonexistent` → 0 hits (PASS).

## Verdict — **H3 (bounded tracing cannot separate these)**
**Distinguishing sentence:** 19 of 70 residual sites have no direct E8 to 0x7cd9f5 within the 96-byte backward window (verified by independent raw E8 scan), 5 sites decode with `unknown` index source, and the initializer itself contains no 48-slot coverage evidence — so the bounded window cannot establish H1 for every residual site, while no distinct base/initializer byte evidence establishes H2 either.

Interpretation caveat: absence of an in-window E8 does **not** prove a second population — the same initializer may be reached >96 bytes upstream. Per card discipline we do not claim runtime ordering, call frequency, or values not present in the raw file.

## Negative controls (all PASS)
- `+0x10000` shifted VA `0x7dda56` bytes = `0485c07311f7d883d2008bf0f7da804d` ≠ control → rejected (PASS).
- `0xdeadbeef` → no section (unmapped) → rejected (PASS).
- Fabricated symbol → 0 hits (PASS).
- Every raw E8 hit detail-verified before count (71/71, 55/55, 0 rejected) (PASS).
- BSS-only `0xb781a0` → `va_to_file=None` → rejected (PASS).
- No runtime claims; all statements are static file-image facts (PASS).

## Invariants
16 invariants, **all PASS** (sha256, three byte controls, E8-71, E8-55, shifted-VA rejection, DEADBEEF unmapped, fake symbol zero, BSS rejection, raw-detail verification, section-map text/rdata/data, >=3 residual windows, all residual bytes listed, static-only labels). See `result.json.invariants`.

## Deliverables
- `result.json` — full structured result (file hash, section proof, all controls, all E8 sites, all residual windows + decodes, base scan, initializer decode, symbols, negatives, verdict, invariants).
- `evidence.txt` — human-readable full evidence dump including all residual site byte windows and initializer instruction bytes.
- `SUMMARY_B.md` — this file.
