# Card A summary — R462 HY4-free static main attack

## Identity (measured)
- EXE: `ra2bench/gamemd.exe`
- size = **4825360** bytes; sha256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- expected sha256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`; match = **True**
- ImageBase = 0x400000; `.text` VA 0x401000 / raw 0x1000 / size 0x3e0000; `.rdata` VA 0x7e1000 / raw 0x3e1000 / size 0x31000

## Targets verified by own rel32
| site | E8 bytes | rel32 | computed target | = 0x7D0A20 |
|---|---|---|---|---|
| 0x7CC8DA | `e841410000` | 0x4141 | 0x7D0A20 | yes |
| 0x7CE014 | `e8072a0000` | 0x2a07 | 0x7D0A20 | yes |

Both are direct E8 calls to 0x7D0A20 and both are immediately followed by `83c40c` (`add esp,0xC`).

## Arg triad (the three pushes immediately before each call, measured; see evidence addendum)
- **0x7CC8DA**: arg1 `0x7cc8c8 push 0xAC` (constant); arg2 `0x7cc8d3 push [0x87C1E0]` (global dword); arg3 `0x7cc8d9 push ebx`. `ebx` source is in-window: `0x7cc8bb mov ebx,eax`, where `eax` = return of `call 0x7C9430` at 0x7cc8b6. No `cmp/jb/mov` min chain in the 0x40 bytes before the call; `edi` is computed as pointer `lea edi,[ebx+0xAC]` at 0x7cc8cd.
- **0x7CE014**: arg1 `0x7ce00a push 0x6` (constant); arg2 `0x7ce00c push 0xB782B8` (global address); arg3 `0x7ce011 push [ebp+0x10]` (caller stack parameter — its producer is **outside this window**, not determinable here, no extrapolation). The pre-call window contains only zero-tests (`cmp byte [esi],0` at 0x7cdff1, `cmp dword [ebp+0x10],0` at 0x7ce004) — no `cmp/jb/mov` min chain and no edi length chain.
- The two triads differ: `[constant, global, returned-pointer-ebx]` vs `[constant, global-address, stack-parameter]`.

## Post-call writeback (E8 .. +0x40, measured)
- **0x7CC8DA**: `lea eax,[esi+0x1c]`; `mov [ebp-8],ebx`; `add esp,0xC`; `sub [ebp-8],esi`; `mov [ebp-4],eax`; `mov [ebp-0x10],7`; `mov eax,[ebp-0xc]`; `mov [eax],edi`; `mov [ecx+eax],edi`. It DOES compute a length via `sub ...,esi` — but the destination is the **local `[ebp-8]`**, not `[esi+4]`. It writes `edi` through computed pointers `[eax]` / `[ecx+eax]`.
- **0x7CE014**: after the call only `add esp,0xC`; then `cmp [ebp+0x14],0` and a sibling call at 0x7CE02C with the same shape (`push 4`, `push 0xB782C0`, `push [ebp+0x14]`, `call 0x7D0A20`, `add esp,0xC`). **No memory write at all** in the 0x40-byte post window.
- Specific checks for both sites: `sub [esi+4],edi` = NOT FOUND; `add [esi],edi` = NOT FOUND; any write to `[esi]` = NOT FOUND; any write to `[esi+4]` = NOT FOUND; any write to `[ebp+8]` = NOT FOUND.

## Cross-refs and counter-controls (measured)
- Bare E8+rel32 scan of `.text`: **11** direct calls to 0x7D0A20: `0x7C9549, 0x7C9660, 0x7CC8DA, 0x7CDDDB, 0x7CDE0C, 0x7CE014, 0x7CE02C, 0x7D0FCF, 0x7D1013, 0x7D48B1, 0x7D5EDC` — matches R460's 11.
- `disasm_lite` 64KB-chunk aligned linear sweep found only **3** (`0x7D1013, 0x7D48B1, 0x7D5EDC`) and did **not** include the two sites. This is a linear-sweep desynchronization false negative: both sites' own E8 bytes decode exactly to 0x7D0A20 and they are in the verified bare set. Aligned != bare; the bare rel32 method (11) is authoritative here and consistent with R460. Both target sites confirmed in that set.
- Of the 11, seven are followed by `add esp,0xC` in the next 16 bytes, including both sites (and 0x7CE02C).
- Raw whole-image byte counts: `e841410000` = **2**, `e8072a0000` = **1**; `deadbeef` = **0**; function-entry `558bec57568b750c8b4d108b7d088bc1` = **2**.
- Wrong anchor 0x7D0A21: aligned **0** / bare **0**. Random anchor 0x7D0A22: aligned **0** / bare **0**. No accidental rel32 hits.

## Verdict: **H2 (heterogeneous)**
Neither site matches the R461 cursor model, and the two sites differ from each other.

Supporting evidence:
1. R461's signature `sub [esi+4],edi` + `add [esi],edi` is absent at both sites (0 occurrences in 0x60/0x40 windows).
2. No `cmp/jb/mov` min(capacity,length) chain exists before either call; `edi` at 0x7CC8DA is a pointer (`ebx+0xAC`), and `edi` is not part of the arg triad at 0x7CE014.
3. Push sources are constants/globals/parameters/return value, not the `[esi]`-object's `[esi]`/`[esi+4]` fields.
4. 0x7CC8DA writes a length into local `[ebp-8]` and writes `edi` through `[eax]`/`[ecx+eax]`; 0x7CE014 writes nothing post-call — structurally distinct from each other and from R461.

Against H1: points 1–4 directly falsify the isomorphic-cursor claim.
Against H3 as a *complete* answer: H3's static boundary is real (no runtime object identity provable), but the local byte-level dataflow IS sufficient to reject H1 and to separate the two shapes; H3 is retained only as a caveat, not as the verdict.

Excluded judgments:
- "Both sites are the same cursor-advance object as R461" — excluded by writeback set and push sources.
- "The two sites are isomorphic to each other" — excluded (arg triads and post-call writes differ).
- "Aligned disasm_lite's 3-call result disproves 11" — excluded; own-rel32 byte verification confirms 11, matching R460.

Still missing / not claimable:
- Runtime values of `[0x87C1E0]`, `0xB782B8`, `[ebp+0x10]`, `[ebp+0x14]`; semantic purpose of 0x7D0A20's three parameters.
- Whether `0x7CC8DA`'s `[ebp-8]` length later flows into `[esi+4]` outside this window.
- Object identity/owner of `ebx`; no dynamic trace permitted this round.

## Operations
- Rounds used: **1** (single batched forensic command; one small correction/append + summary write). OVERTIME: **no**.
- No `gamemd.exe` launch, no full-`.text` detail scan (only local windows with detail; chunked disasm_lite for cross-refs). No orphan processes from this work.
- Files written: `_r462/cardA_evidence.txt`, `_r462/cardA_summary.md` only.
