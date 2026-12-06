# R376 Card B Summary

**Role:** R17 executor (family=hy4, provider=magpie-anthropic, model=work/cn:hy4flash-free)
**Card:** S376-R376-B — container owner at 0x648340 and exact-start entries 0x6291d0 / 0x62d760
**Harness turns used (actual):** 29

## Result

- **File verified:** `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`; image base `0x400000`; `.text` `[0x401000,0x7e038d)` raw `0x1000` size `0x3e0000`.
- **Verdict: H3.** The evidence is *decidable* (byte windows and xrefs separate the sites clearly), but neither H1 nor H2 holds as written.

### Three sites, independently recomputed

| VA | exact start? | Owner | nearest pre ret/int3 | nearest post ret | direct E8 xrefs |
|---|---|---|---|---|---|
| `0x648340` | **No** — interior offset 5 | 6-byte `add byte ptr [eax-0x3c6f6f70], dl` = `00 90 90 90 90 c3` starting `0x64833b` | `0x64831a` (dist 38) | none in window | 0 |
| `0x6291d0` | **Yes** | `mov eax, dword ptr [0xac4914]` = `a1 14 49 ac 00` | `0x6291cc` (dist 4) | `0x62920a` (dist 58) | 0 |
| `0x62d760` | **Yes** | `ret` = `c3` | `0x62d752` (dist 14) | `0x62d775` (dist 21) | 0 |

### Candidate starts at `0x648340` (detail=True)

- `0x64833b` → `00 90 90 90 90 c3`, `add byte ptr [eax-0x3c6f6f70], dl`, size 6 — **clean 6-byte container ending in `c3`**.
- `0x648340` → `c3`, `ret`, size 1 — also a valid decode at that byte, but it is the *last byte* of the `0x64833b` container; byte-resynchronized ownership from the preceding boundary is the 6-byte instruction at `0x64833b`.
- Ret boundary lies at `0x648340` itself (the `c3` byte) only under the misaligned decode; the resynchronized decode places the `c3` at offset 5 of the `0x64833b` instruction. R375's label is reproducible from raw bytes.

### `0x6291d0` mov global and callers

- Global address read: `0xac4914` (bytes `a1 14 49 ac 00`), matches R375.
- Direct call xrefs to containing start `0x6291d0`: **0** (decoder sweep + raw E8-rel32 cross-check over all 4 MB of `.text`).
- Symbol file has zero hits at any of the three VAs — no containing-function-start evidence.

### Hypothesis reasoning

- **H1 rejected:** only `0x648340` is an interior byte; `0x6291d0` and `0x62d760` are genuine exact instruction starts with no operand-interior interpretation.
- **H2 rejected:** although exact starts at ret/nop boundaries exist (`0x6291d0`, `0x62d760`) and one site is a misaligned interior (`0x648340`), there are **no direct E8 call xrefs** and **no containing function start** for any site, so the "callers can be located by direct xref" requirement fails.
- **H3 selected:** the sites are distinguishable from bytes (one interior, two exact starts), but the data refute both H1 and H2; H3 is the only supported label among the three.

**Distinguishing sentence:** Byte windows show exact starts (`0x6291d0` mov, `0x62d760` ret, `0x648340` interior of `0x64833b`), but no site has a direct E8 call xref or a containing function start in symbols, so neither H1 nor H2 is fully supported; the data are decidable but neither hypothesis holds as stated.

### R375 label reproduction

All three R375 labels reproduce: `0x648340` interior of `0x64833b` (offset 5, 6-byte `add` ending `c3`); `0x6291d0` exact start `mov eax,[0xac4914]`; `0x62d760` exact start `ret`. R375 `mid_instruction_rows` VAs are exactly `0x48db70, 0x6291d0, 0x62d760, 0x648340`.

### Controls

- Positive: bytes16 at all three sites match the required hex; byte-verified address formula holds; R375 mid-VA set exact.
- Negative: `0x7cbe3e` bytes16 = `837c240c00538b5c2414893d0082b700` and distinct from all sites; `0xdeadbeef` unmapped; fabricated symbol `R376_FABRICATED_SYMBOL_NO_SUCH_ENTRY` has 0 hits.
- All 13 invariants PASS (`all_pass=true`).

### Method discipline

- `disasm_lite` streaming sweep: 4 KB windows, 2 KB step, 2,632,533 instruction starts (capstone batch resync after invalid bytes).
- `detail=True` used only on: three 192-byte boundary windows, two candidate starts at `0x64833b`/`0x648340`, the `0x6291d0` mov, and hit instructions. Never over the whole 4 MB `.text`.
- Direct E8 xrefs verified two ways: decoder-identified `call` targets and a raw `E8 rel32` byte cross-check over every `.text` byte.

## Artifacts (all under `_r376/cardB/`)

- `result.json` — structured deliverable (file, controls, per-VA rows, candidate starts, R375 reproduction, hypotheses, invariants).
- `evidence.txt` — full reproducible evidence log.
- `analyze.py` — single bounded analysis script (input only from `_r375/cardB/result.json`).
- `SUMMARY_B.md` — this file.

No files outside `_r376/cardB` were modified. No baselines, gates, or FACT_INDEX touched. `gamemd.exe` was never launched.
