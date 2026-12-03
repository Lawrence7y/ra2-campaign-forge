# R299-C SUMMARY — ALLOC_SIZE_PROVENANCE

**Verdict: ALLOC_SIZE_PROVENANCE UNMAPPED**

## Strict-window reproduction
- call sites: 2832
- exact-immediate callers: 1681 (expected 1681)
- distinct immediates: 136 (expected 136)
- global 0xabed14 frequency: 2 (expected 2)
- push 0x7c8d20 in windows: 0 (expected 0)
- baseline_ok=True, controls_ok=True

## Top-20 immediate frequency table
| rank | raw | hex | count |
|---:|---|---|---:|
| 1 | 0x10 | 0x10 | 232 |
| 2 | 8 | 0x8 | 176 |
| 3 | 0x1c8 | 0x1c8 | 150 |
| 4 | 0xc | 0xc | 132 |
| 5 | 4 | 0x4 | 82 |
| 6 | 0x18 | 0x18 | 67 |
| 7 | 0x28 | 0x28 | 66 |
| 8 | 0x20 | 0x20 | 50 |
| 9 | 0x14 | 0x14 | 34 |
| 10 | 0x100 | 0x100 | 29 |
| 11 | 0x85 | 0x85 | 29 |
| 12 | 0x24 | 0x24 | 27 |
| 13 | 0x40 | 0x40 | 25 |
| 14 | 0xb0 | 0xb0 | 24 |
| 15 | 0x188 | 0x188 | 21 |
| 16 | 1 | 0x1 | 21 |
| 17 | 0x2c | 0x2c | 19 |
| 18 | 0x1c | 0x1c | 18 |
| 19 | 0x4c | 0x4c | 17 |
| 20 | 0x6c | 0x6c | 16 |

## Top-12 provenance summary
| value | freq | field/absolute hits | constructor-body matches | equal to known vtable |
|---|---:|---:|---:|---|
| 0x10 | 232 | 10 | 0 | False |
| 0x8 | 176 | 29 | 0 | False |
| 0x1c8 | 150 | 0 | 0 | False |
| 0xc | 132 | 8 | 0 | False |
| 0x4 | 82 | 72 | 0 | False |
| 0x18 | 67 | 1 | 0 | False |
| 0x28 | 66 | 6 | 0 | False |
| 0x20 | 50 | 8 | 0 | False |
| 0x14 | 34 | 15 | 0 | False |
| 0x100 | 29 | 12 | 0 | False |
| 0x85 | 29 | 1 | 0 | False |
| 0x24 | 27 | 2 | 0 | False |

## Controls
- 0x5d85b6 call site present: True
- 0x5d8752 call site present: True
- fake 0x7c8e18 callers: 0
- push 0x7c8d20 in windows: 0
- negative control 0xdeadbeef hits: 0

## SELFCHECK
- cited addresses: 215
- PE byte mismatches: 0
- baseline_ok=True controls_ok=True

## SHA256
| file | sha256 |
|---|---|
| binary | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 |
| evidence.py | dc98b02a4eabf6154ec549da72c28a0218b3fe94d5bc14b04e18eae1aee4164b |
| result.txt | 3e6751ab59fd240ce5440f7a5bda5b65275860bc840154d55feaca19a0c55dae |
