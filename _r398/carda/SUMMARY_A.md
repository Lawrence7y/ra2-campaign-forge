# S398 R398 Card A — Summary

## Verdict: **H1** (wrapper-write from traceable global source)

The wrapper writes a traceable global to the stack at 0x7c9430 (push dword [0xb782c4]); with two pushes outstanding at 0x7c945d [esp+4] aliases entry_ESP-4 holding that global copy, while the caller incoming slot entry_ESP+4 was already consumed at 0x7c9436.

## Key evidence
- SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` — PASS
- ImageBase 0x400000; .text VA 0x401000 raw 0x1000 rsize 0x3e0000; .data VA 0x812000 raw 0x412000 rsize 0x6c000 — PASS
- Bytes at 0x7c9430/0x7c945d/0x7c9461/0x7d06e8 verified — PASS
- E8 disp 0x7282 at 0x7c9462 resolves to 0x7d06e8 — PASS
- skipdata-aligned decode 0x7c9400..0x7c9480 (detail=False): 48 instructions; detail=True only on 9 interesting instructions (<=20)
- Wrapper 0x7c9430..0x7c9461: 17 instructions; writes to ESP-relative slots: push @0x7c9430 (global 0xb782c4), push @0x7c9436 (caller slot); global VA referenced: 0xb782c4
- At 0x7c945d ESP=entry_ESP-8, so [esp+4]=entry_ESP-4 = the value pushed from [0xb782c4] at 0x7c9430; caller incoming [entry_ESP+4] was consumed at 0x7c9436 as [esp+8]
- Pattern e882720000: 1 hit(s) in .text — genuine call to 0x7d06e8
- Symbols.json tokens: 7c9430=0, 7c945d=0, 7c9461=0, 7d06e8=0, b782c4=0, ZZZ_NO_SUCH_398_A=0
- Negative token ZZZ_NO_SUCH_398_A: 0 hits — PASS
- Alignment stable across seeds 0x7c9400 / 0x7c9430 — PASS

## Controls / invariants
| name | status |
|---|---|
| sha256_matches | PASS |
| imagebase_0x400000 | PASS |
| text_data_sections | PASS |
| byte_strings_exact | PASS |
| e8_disp_resolves_0x7d06e8 | PASS |
| detail_true_bounded_to_20 | PASS |
| single_pattern_call_site | PASS |
| negative_token_zero_hits | PASS |
| wrapper_not_thunk | PASS |
| va_offset_roundtrip | PASS |
| alignment_stable | PASS |
| no_runtime_values_inferred | PASS |
| write_scope_only_r398_carda | PASS |

Actual harness turn count: 4
Scope: only _r398/carda written; no runtime values inferred; no baselines/gates/FACT_INDEX touched.
