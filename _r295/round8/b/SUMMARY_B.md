# R295 round8 card B — SUMMARY (exec, hy4)

## Task
Determine whether, among all direct E8 callers of `0x528c00`, the call at `0x5d76a9` is the only one whose arg1 comes from an object with a `0x7ee350`/`0x7b5440`-family vptr (H1), or whether a second call site exists with a distinct arg1 provenance (H2).

## Hypotheses
- **H1**: Only one such call site; `0x5d76a9` is unique.
- **H2**: A second call site exists with a traceable distinct object origin.

## Verdict: **H2**

A second call site (in fact many) exists with a distinct arg1 provenance. The 67 direct E8 callers of `0x528c00` resolve into **32 distinct arg1 provenance groups** (grouped by the exact last-write operand string). `0x5d76a9`'s provenance (`esi, dword ptr [esp + 0x6c]`) is unique — no other caller shares it — but multiple other callers pass arg1 from demonstrably different source chains and different vptr-family object contexts.

## Exact numbers / evidence
| Item | Value |
|---|---|
| PE sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (match) |
| Corpus sha256 | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` (match) |
| Corpus lines | 1,392,706 (all parsed) |
| Raw E8 instructions decoded | 68,245 |
| Direct E8 callers of `0x528c00` | **67** |
| Direct E8 callers of `0x526d90` (comparison) | **3** |
| Distinct arg1 provenance groups | **32** |
| Other provenance groups (≠ `0x5d76a9`) | **31** |
| Callers whose final push source reg = `esi` | 2 (`0x4f1fe1`, `0x5d76a9`), with different last-write operands |
| Global literal `0x7ee350` occurrences in operands | **1** (`0x5c1530`, in a constructor function) |
| Global direct calls to `0x7b5440` | 123 |
| Callers with enclosing-fn `0x7eeXXX`/`0x7b5XXX` vptr-family writes | **10** (9 in fn `0x5cf8d7`, 1 in fn `0x76c28a`) |

### Notable second call sites
- `0x4f1fe1`: pushes `esi` as arg1, but last write `esi, dword ptr [esp + 0x24]` — a different object chain than `0x5d76a9`'s `[esp + 0x6c]`.
- `0x5cf9f0` / `0x5cfa65` / `0x5cfaf0` / `0x5cfb63` / `0x5cfbef` / `0x5cfcf4` / `0x5cfd69` / `0x5cfe50` / `0x5cffb5` (function `0x5cf8d7`): enclosing function writes vptrs `0x7eeb54`, `0x7eeb34`, `0x7eeb14` — a distinct object family from `0x5d76a9`.
- `0x76c555` (function `0x76c28a`): enclosing function writes vptr `0x7eea54` — another distinct vptr-family object.

### `0x5d76a9` specifics
- Bytes `e85215f5ff` at `0x5d76a9`: PASS (unique).
- Prior `push esi` at `0x5d76a1`: present in the 80-line window; last write `esi, dword ptr [esp + 0x6c]`.
- Literal `0x7ee350` or `0x7b5440` in the 80-line window: **0**.
- The `0x7eee74` write at `0x5d7582` is in the *previous* function (separated by a `ret`), not in `0x5d76a9`'s own function body.

### Important caveat about `0x7b5440`
`0x7b5440` is a **function** (`mov eax, [ecx]; ... ret`) that reads `[ecx]` — the object's vptr — as a string pointer. It is not itself a vptr value. Round7's statement that "callee passes arg1 to `0x7b5440` whose `[ecx]` is read as a string pointer" is confirmed: the callee `0x528c00` at `0x528c0b` loads `[esp+0x430]` (the 2nd stack argument) into `ecx` and calls `0x7b5440`. The card's "arg1 is the last push before the E8" is a simplification; with `ret 0x10` (16 bytes = 4 stack args), the last push is stack arg1 at `[esp+0x42c]`, and the second-to-last push is stack arg2 at `[esp+0x430]` — the one passed to `0x7b5440`.

### Controls
- Positive ctrl 1 (unique `0x5d76a9` `e85215f5ff`): **PASS**.
- Positive ctrl 2 (unique `0x528c00` line): **PASS**.
- Positive ctrl 3 (last ret of `0x528c00` = `c2 10 00` at `0x528dbd`): **PASS**. (Later `c20c00` rets at `0x528ec4/0x528ef9` belong to a separate function `0x528e00`.)
- Negative ctrl (fabricated `0x12345678`): 0 E8 callers: **PASS**.
- Script exit code: 0. Output: 3272 lines, LF-only. No orphan processes. `DONE-B H2`.

## Deliverables
- `_r295/round8/b/evidence_b.py` — the single-run evidence collector.
- `_r295/round8/b/result_b.txt` — full LF-only stdout of the script (contains all 67 caller VAs/bytes, 40-line windows for each, 80-line window for `0x5d76a9`, provenance groups, controls, verdict).
- `_r295/round8/b/SUMMARY_B.md` — this file.
