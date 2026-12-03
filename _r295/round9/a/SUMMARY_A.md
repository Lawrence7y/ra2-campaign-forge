# R295 round9 card A — SUMMARY_A.md

Verdict: **H2** (distinct second family relative to the `0x5c1470` initializer).

Machine-checkable key lines (from `result_a.txt`):

```text
PE_SHA256_MATCH=True
CORPUS_SHA256_MATCH=True
CORPUS_LINE_COUNT_MATCH=True
CALLER_COUNT=67
DISTINCT_CALLERS_WITH_VT_HIT=10
KNOWN_SITES_ALL_PRESENT_EXACT=True
INIT_NO_VT_WRITES=true
INIT_CALLS_5d5b60=True
INIT_CALLS_5c5a30=True
ALL_CONTROLS_PASS=True
DONE
FAMILY_VERDICT=H2
```

## Evidence

- Direct E8 callers of `0x528c00`: **67**, matching the expected count; includes both negative-control anchors `0x5d76a9` and `0x4f1fe1`.
- 10 distinct callers have enclosing functions containing one of the four vt values `0x7eeb54`, `0x7eeb34`, `0x7eeb14`, `0x7eea54`:
  `0x5cf9f0,0x5cfa65,0x5cfaf0,0x5cfb63,0x5cfbef,0x5cfcf4,0x5cfd69,0x5cfe50,0x5cffb5,0x76c555`.
- Their enclosing functions are `0x5cf8e0` and `0x76c393`. Write destinations are register-direct `[edi]` (`0x7eeb54`), `[esi]` (`0x7eeb34`), `[ebp]` (`0x7eeb14`, `0x7eea54`). One cross-check site also uses `[esi+0x44]` (`0x7eea54` at `0x5cee2f`), in a function outside the 67-caller set.
- Cross-check sites verified byte-exact: `0x5cf94e`, `0x5cf967`, `0x5cf987`, `0x5cee2f`.
- `0x5c1470` writes **none** of the four vt values; its direct callees `0x5d5b60` and `0x5c5a30` (called at `0x5c1494` and `0x5c14a0`) also write none. The vt-writing enclosing functions `0x5cf8e0` and `0x76c393` do not call `0x5c1470`, `0x5d5b60` or `0x5c5a30` directly.
- Controls: positive `0x5cf94e` detected; negative fake `0x7eeb00` gives 0 operand hits; caller-anchor control passes. `ALL_CONTROLS_PASS=True`.

## Interpretation scope

No runtime object identity or concrete C++ class names asserted. The verdict is a static code-pattern distinction: the vt-writing `0x528c00` callers use a distinct destination-register/displacement pattern and do not share the `0x5c1470` initializer path.
