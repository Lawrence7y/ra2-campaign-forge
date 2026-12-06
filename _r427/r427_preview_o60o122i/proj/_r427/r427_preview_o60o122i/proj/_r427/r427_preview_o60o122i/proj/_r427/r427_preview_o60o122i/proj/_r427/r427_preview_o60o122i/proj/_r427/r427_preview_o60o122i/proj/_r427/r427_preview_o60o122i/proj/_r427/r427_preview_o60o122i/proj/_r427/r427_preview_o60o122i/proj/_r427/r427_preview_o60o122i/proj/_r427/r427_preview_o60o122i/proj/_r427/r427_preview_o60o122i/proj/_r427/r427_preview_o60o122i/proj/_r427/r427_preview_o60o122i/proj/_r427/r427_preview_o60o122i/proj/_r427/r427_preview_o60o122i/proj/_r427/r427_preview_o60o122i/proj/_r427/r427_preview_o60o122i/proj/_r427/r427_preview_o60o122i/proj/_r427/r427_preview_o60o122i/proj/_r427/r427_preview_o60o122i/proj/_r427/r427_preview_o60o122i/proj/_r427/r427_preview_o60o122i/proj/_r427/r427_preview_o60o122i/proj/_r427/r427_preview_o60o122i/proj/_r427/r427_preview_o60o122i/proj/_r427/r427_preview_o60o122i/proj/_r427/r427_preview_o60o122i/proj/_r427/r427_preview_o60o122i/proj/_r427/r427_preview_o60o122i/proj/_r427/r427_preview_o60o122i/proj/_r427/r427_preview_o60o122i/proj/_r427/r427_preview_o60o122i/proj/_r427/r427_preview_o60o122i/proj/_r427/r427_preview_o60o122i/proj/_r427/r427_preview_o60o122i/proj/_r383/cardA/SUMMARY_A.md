# R383 Card A summary

sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches card). Image base `0x400000`; sections read from pefile.

## Decode result

- `0x7c8f46`: `call 0x7c8f5e` / `call 0x7ceaff` / `mov dword ptr [0xb781a0], eax` / `call 0x7ceaaf` / `fnclex` / `ret` (first ret at `0x7c8f5c`).
- `0x7c8f5d`: `ret` only (bare no-op callback); the code at `0x7c8f5e` is the first E8 callee of `0x7c8f46`, not part of the `0x7c8f5d` entry.
- Direct callee `0x7c8f5e` includes `mov dword ptr [0x87c4d4], 0x7ceb82` (raw-backed .data). `0xb781a0` is a .data BSS slot with no file-backed bytes; the instruction that writes it is in .text.
- No push immediate maps to .rdata with readable ASCII; no IAT/printf-like call in either bounded window.

## Verdict

**H1 (qualified).** 0x7c8f46 decodes to call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret and its direct callee 0x7c8f5e writes [0x87c4d4], while 0x7c8f5d decodes to a single ret, and there are zero .rdata-string pushes and zero printf-like call targets in either bounded window, so the bytes distinguish a low-level thunk plus a no-op callback (H1, qualified), not logging (H2) and not undecidable (H3).

H2_supported=False; H3_supported=False.

## Controls

- Positive: sha256, image base, .text/.data VA+raw bounds, and all five bytes16 literals PASS.
- Negative: +0x10000 literals rejected; `0xdeadbeef` unmapped; fabricated symbol `__R383_FABRICATED_NO_SUCH_SYMBOL__` has zero hits; all .text raw hits detail-verified; BSS literal rejected; no runtime claims.

## Invariants

all_invariants_pass=True

Actual harness turn count: **15** (requested 80).

Artifacts: `_r383/cardA/result.json`, `_r383/cardA/evidence.txt`, `_r383/cardA/SUMMARY_A.md`.
