# S295-R20-B SUMMARY

## Inputs (verified)
- `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (match).
- `_r281_lead/insn.tsv` sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` (match), 1,392,706 instructions.
- `out/reverse/symbols.json`; PE image_base `0x400000`, 5 sections; pefile VA→file mapping; no gamemd.exe launch.

## Function window at init site 0x5d86d0
ret/int3-bounded, `0x005d86cb`–`0x005d872a`, **32 instructions** (cap 300, exact count 32; full dump in `result_b.txt`).

## Store records (vptr values in window)
| Addr | Bytes | Kind/Dest | Stored value | Meaning |
|---|---|---|---|---|
| `0x005d86eb` | `c70640ed7e00` | inst `[esi]` | `0x007eed40` | base VectorClass vptr, first |
| `0x005d8713` | `c70620ed7e00` | inst `[esi]` | `0x007eed20` | derived DynamicVectorClass vptr, last |

Preceding-8-instruction context for both is in `result_b.txt`. **Card discrepancy:** the card cites absolute-global `C7 05` encodings at these two addresses; measured bytes are instance stores `C7 06` into `[esi]` (the object under construction). The `C7 05` stores into global `0xabfda0` occur at other addresses (below).

## Branch analysis
- `0x005d86f1 je 0x005d8713` — target is between the stores, but it **lands on** the final derived store (both arms converge there).
- `0x005d86f9 je 0x005d8700` — target between the stores, rejoins via unconditional `jmp 0x005d86fe` → `0x005d8713`.
- Conditional jump count 2; jumps targeting past the final store **0**. The derived store at `0x5d8713` is reachable on every path from the function entry. `test eax,eax` only selects whether `ecx` or a heap allocation fills `[esi+4]`; it never selects the vptr.

## Whole-corpus store counts (`C7 05 disp32 imm32`, absolute disp32)
- `0x007eed20` → global `0xabfda0`: **8** stores at `0x5d5af1, 0x5d5e45, 0x5d5ea5, 0x5d5f01, 0x5d604d, 0x5d60a0, 0x5d6181, 0x5d61d4` — none in init window.
- `0x007eed40` → global `0xabfda0`: **1** store at `0x5d5b28` — not in init window.
- Instance `[esi]` stores: derived 1 (`0x5d8713`); base 4 (`0x5d86eb, 0x5d88b6, 0x5d8906, 0x5d8a08`).
- Global-store-site windows: `0x5d5af1` window has a guarded init (jne skip); `0x5d5b28` window has a teardown/clear path — both are separate functions, not the 0x5d86d0 init site.

## PE tables / RTTI
- `0x7eed20`: slots `0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110`; COL `0x806f28`; COL+12 TD `0x8307f0`; symbol `?$DynamicVectorClass@PAVMultiplayerGameMode@@` (bases include `?$VectorClass@PAVMultiplayerGameMode@@`).
- `0x7eed40`: slots `0x5d88b0, 0x5d8550, 0x5d8590, 0x5d8640`; COL `0x806f58`; COL+12 TD `0x8307b8`; symbol `?$VectorClass@PAVMultiplayerGameMode@@`.
- Raw dword bytes printed in `result_b.txt`; RTTI names resolved via `symbols.json` classes (in-place TD+12 is not a name pointer in this build).

## Controls
- Card literal positive control at `0x5d86eb`/`0x5d8713` (`c705a0fdab0020ee7e00`/`c705a0fdab0040ee7e00`): literal mismatch, measured `c70640ed7e00`/`c70620ed7e00`.
- Measured-byte positive control: pass (both addresses recovered exactly as byte-verified).
- Negative control fake global `0xabfdfc`: 0 corpus stores, 0 raw-image pattern hits — pass.
- Byte selfcheck: cited 28, mismatch 0.

## Verdict
**VPTR_VERDICT: FIXED_OVERRIDE** — at the init site the base vptr is written first and the derived vptr second, both unconditionally; no branch skips the final store. The base value is only transient. (The card's absolute-global premise does not match the bytes at 0x5d86d0; the measured site stores to the object pointer `[esi]`.)

## Artifact hashes
- `_r295/round20/cardB/evidence_b.py` sha256 `cfa08af165badf5645f5f78cb432a152166330c52461c26c12a53479f7394bf0`
- `_r295/round20/cardB/result_b.txt` sha256 `8c6ea4b75597082db24301382d0a2630a27d1a379588b7d038cfc5d7554582c8`
