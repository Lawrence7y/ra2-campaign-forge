# R295 round9 card B — SUMMARY

## Verdict

`ARG1_VERDICT=INDETERMINATE` — **no verdict emitted**: the mandated negative control FAILED. Per card section 7 ("If any control fails, print CONTROLS_FAILED and no verdict"), neither H1 nor H2 may be asserted this round.

The card requires `SUMMARY_B.md` to carry "the verdict H1 or H2", but the card's own control gate prohibits a verdict when a control fails. Resolving in favor of the control gate: the summary records `INDETERMINATE` with the failing control, rather than fabricating H1/H2.

## Controls

| Control | Result |
|---|---|
| Positive: exactly 3 calls to `0x7b5440` in `0x528c00` | **PASS** (`0x528c13`, `0x528c23`, `0x528c35`) |
| Negative: no call to `0x7b5440` in `0x526d90` | **FAIL** — corpus has `e89be62800` `call 0x7b5440` at `0x526da0`, inside `0x526d90..0x526e6f` |
| Positive: last ret of `0x528c00` is `c21000` at `0x528dbd` | **PASS** |
| Positive: 67-caller list contains `0x5d76a9` and `0x4f1fe1` | **PASS** |

`CONTROLS_FAILED` printed; verdict withheld.

## Evidence obtained despite the control failure

- PE sha256 `73201cc0...7476` and corpus sha256 `3677ef4c...55bd6e` both MATCH; corpus 1,392,706 lines MATCH.
- Direct E8 callers of `0x528c00`: **67**, complete sorted list in `result_b.txt` line 14.
- Anchors: `0x5d76a9` bytes `e85215f5ff` with `push esi` at `0x5d76a1` (MATCH); `push esi` at `0x4f1fde` (MATCH).
- Last write to pushed `esi` within 40-instruction backward window:
  - `0x5d76a9`: `005d7655  8b74246c  mov esi, dword ptr [esp + 0x6c]` — class `memory_displacement`
  - `0x4f1fe1`: `004f1fcf  8b742424  mov esi, dword ptr [esp + 0x24]` — class `memory_displacement`
  - Different classes: **NO** (both memory displacement). Distinct exact operand strings: **YES**. So the two sites have distinct provenance operands but are NOT in different source-kind groups; the paired group-distinctness condition for H2 is not satisfied.
- Forward scan of `0x528c00`: last ret `c21000` at `0x528dbd`; three `0x7b5440` calls at `0x528c13` (`e828c82800`), `0x528c23` (`e818c82800`), `0x528c35` (`e806c82800`).
- Immediately preceding `mov ecx` sources:
  - `0x528c13` ← `0x528c0b  8b8c2430040000  mov ecx, dword ptr [esp + 0x430]`
  - `0x528c23` ← `0x528c18  8b8c2430040000  mov ecx, dword ptr [esp + 0x430]`
  - `0x528c35` ← `0x528c28  8b8c242c040000  mov ecx, dword ptr [esp + 0x42c]`
- Independent push-count: every one of the three call sites has cumulative pushes = **4** (the four prologue pushes `ebx/ebp/esi/edi`), with **0** argument pushes added. Under `ret 0x10`, `[esp + 0x430]` maps to **arg2** and `[esp + 0x42c]` to **arg3**. Mapping derived from push order and displacement only — no round8 ESP-depth assumption reused.
  - `0x528c13 → arg2`, `0x528c23 → arg2`, `0x528c35 → arg3`
  - No call site in this function passes `arg1` to `0x7b5440`; arg1 (`[esp + 0x42c]`-minus-4, i.e. `[esp + 0x428]`) is not observed as an `ecx` source here.
- No runtime object identity or C++ class names asserted.

## Machine-readable lines (as printed in `result_b.txt`)

```
CONTROLS_FAILED
ARG1_VERDICT=INDETERMINATE
CONSUMER_MAP=
DONE
ARG1_VERDICT=INDETERMINATE
CONSUMER_MAP=
```

## Deliverables

- `_r295/round9/b/evidence_b.py` — single self-contained script (no `gamemd.exe`, no `md.disasm detail=True`, read-only corpus via `lib295.Corpus`).
- `_r295/round9/b/result_b.txt` — 148-line LF-only full stdout, no CR bytes, sha256 `a0819e96e0b04f6944d03918dd859da58f7740017817a9c580dcb9ff65a0cbd4`.
- `_r295/round9/b/SUMMARY_B.md` — this file.

No orphan processes; no background work left running. No invariant file touched.
