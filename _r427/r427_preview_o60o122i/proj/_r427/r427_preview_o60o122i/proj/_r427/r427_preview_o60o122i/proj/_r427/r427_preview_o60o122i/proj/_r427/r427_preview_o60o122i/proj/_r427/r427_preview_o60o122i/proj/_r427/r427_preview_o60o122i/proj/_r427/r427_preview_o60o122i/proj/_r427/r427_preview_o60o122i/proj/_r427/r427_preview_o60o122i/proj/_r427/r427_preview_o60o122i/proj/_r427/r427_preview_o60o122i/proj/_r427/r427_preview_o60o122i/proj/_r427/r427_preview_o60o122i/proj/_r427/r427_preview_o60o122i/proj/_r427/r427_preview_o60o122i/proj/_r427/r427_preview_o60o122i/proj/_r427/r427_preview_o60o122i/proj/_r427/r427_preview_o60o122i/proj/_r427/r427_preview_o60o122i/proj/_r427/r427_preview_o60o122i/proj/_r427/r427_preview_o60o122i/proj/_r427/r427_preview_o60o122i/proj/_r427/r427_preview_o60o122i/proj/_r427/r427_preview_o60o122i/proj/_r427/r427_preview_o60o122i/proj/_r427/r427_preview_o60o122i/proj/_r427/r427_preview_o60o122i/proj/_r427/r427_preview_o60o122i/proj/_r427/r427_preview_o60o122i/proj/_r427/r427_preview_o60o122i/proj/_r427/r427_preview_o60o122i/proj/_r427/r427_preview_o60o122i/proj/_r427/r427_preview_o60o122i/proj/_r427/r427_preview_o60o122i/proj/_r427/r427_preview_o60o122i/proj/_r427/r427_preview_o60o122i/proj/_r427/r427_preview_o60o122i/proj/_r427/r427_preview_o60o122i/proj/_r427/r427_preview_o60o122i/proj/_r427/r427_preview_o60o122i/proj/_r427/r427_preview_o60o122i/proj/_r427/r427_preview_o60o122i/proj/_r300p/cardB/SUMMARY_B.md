# SUMMARY B: R300P PE data-structure test for 0x87bf50 bounds and stride 0x20

## Verdict
H2 - The range is effectively zero-filled/non-structured in the PE image; the 0x20 stride is not backed by a visible repeated initialized table.

## Key numbers
- PE sha256 recomputed: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches lead: True)
- TSV sha256 recomputed: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches lead: True)
- TSV lines: 1392706
- Bound addresses in .data (VA 0x812000 raw 0x412000 size 0x6c000): 0x87bf50 raw 0x47bf50; 0x87c1b0 raw 0x47c1b0.
- 32-byte string at 0x87bf50: e08bb70000000000e08bb7000101000000000000000000000010000000000000 (matches lead exactly)
- 32-byte string at 0x87bf70: 0000000000000000000000000200000001000000000000000000000000000000
- 32-byte string at 0x87c1b0: 0000000000000000000000000000000000000000000000000000000000000000
- 32-byte string at 0x87bf40 (negative control): 2e3f41566261645f6361737440400000e08bb70000000000e08bb70001010000
- Span bytes: 0x260; nonzero bytes: 13; stride dwords: 20; nonzero dwords: 1
- Only nonzero dword: slot 0 at 0x87bf50 = 0xb78be0; slots 1..19 = 0x0.
- 0x87bf50 TSV refs: 3; 0x87c1b0 TSV refs: 2; 0x87c2a8 TSV refs: 4 (all inside lock-helper bodies).
- Derivation in strict ret-bounded callers: cmp eax,0x87bf50 / cmp eax,0x87c1b0 / sub ecx / sar eax,5 / add eax,0x1c.

## Stride table (20 dwords, addresses 0x87bf50 + 0x20*i)
| index | address | dword | nonzero |
|---:|---|---:|---:|
| 0 | 0x0087bf50 | 0x00b78be0 | 1 |
| 1 | 0x0087bf70 | 0x00000000 | 0 |
| 2 | 0x0087bf90 | 0x00000000 | 0 |
| 3 | 0x0087bfb0 | 0x00000000 | 0 |
| 4 | 0x0087bfd0 | 0x00000000 | 0 |
| 5 | 0x0087bff0 | 0x00000000 | 0 |
| 6 | 0x0087c010 | 0x00000000 | 0 |
| 7 | 0x0087c030 | 0x00000000 | 0 |
| 8 | 0x0087c050 | 0x00000000 | 0 |
| 9 | 0x0087c070 | 0x00000000 | 0 |
| 10 | 0x0087c090 | 0x00000000 | 0 |
| 11 | 0x0087c0b0 | 0x00000000 | 0 |
| 12 | 0x0087c0d0 | 0x00000000 | 0 |
| 13 | 0x0087c0f0 | 0x00000000 | 0 |
| 14 | 0x0087c110 | 0x00000000 | 0 |
| 15 | 0x0087c130 | 0x00000000 | 0 |
| 16 | 0x0087c150 | 0x00000000 | 0 |
| 17 | 0x0087c170 | 0x00000000 | 0 |
| 18 | 0x0087c190 | 0x00000000 | 0 |
| 19 | 0x0087c1b0 | 0x00000000 | 0 |

## Artifact
- result.txt body sha256: f1f16bfcd94b9781347a0899a4ab78df019db3ea0c9bfb373e11cda28f07d1d5
- result.txt full-file sha256: 79ab66f6843133b694915170031ae5d1b3f9ced6dfdfe8ab5ff8f8d5192f647d
