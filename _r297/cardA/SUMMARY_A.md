# R297 Card A SUMMARY - shared slot bodies and vptr install sites

## Turn budget

Requested: 80 turns. Actual: 6 Bash turns plus 3 file turns (2 writes, 2 edits counted within file turns as prepared). The reproducible evidence command was executed in one successful streaming pass; one earlier execution exposed a helper-definition ordering bug and was fixed before the successful run.

## Verdict: H2

The shared slot pairs do implement the same code body byte-for-byte up to the return, but the vptr installation sites are reached from distinct function bodies, and only one of the four installers has any direct caller in the static corpus. Therefore a slot collision proves placement reuse of a shared implementation, not one implementation for a single type or one common direct call chain.

Distinguishing observation: the four store sites are four different functions at four disjoint ranges, and the global direct-call scan over all 1,392,706 rows finds exactly 1 call whose operand is inside a store-containing function. It targets 0x49ecd0 only. No direct call targets 0x49ee06..0x49ee56, 0x49ef9b..0x49efe6, or 0x49efe9..0x49f036.

## Shared-slot body comparison (two rows per pair)

Pair 1, vtable 0x7e5bc4 vs 0x7e5c24, slot 1 = 0x49ea30, slot 6 = 0x49e9a0.

| body | rows to first ret | raw bytes up to ret | first instruction | field accesses | calls / return |
|---|---:|---|---|---|---|
| 0x49ea30 | 26, 0x49ea30..0x49ea63 | 53568b7108578b7c24103b7708752733d285f67e198b41048b4f042bc88b388b1c013bfb75104283c0043bd67cef5f5eb0015bc20400 | push ebx (53) | 3: [ecx+8], [ecx+4], [ecx+eax], all dword | 0 calls; ret 4 |
| 0x49eb50 | 26, 0x49eb50..0x49eb83 | 53568b7108578b7c24103b7708752733d285f67e198b41048b4f042bc88b388b1c013bfb75104283c0043bd67cef5f5eb0015bc20400 | push ebx (53) | 3: [ecx+8], [ecx+4], [ecx+eax], all dword | 0 calls; ret 4 |

Pair 2, vtable 0x7e5be4 vs 0x7e5c04, slot 1 = 0x49eb50, slot 6 = 0x49ea00.

| body | rows to first ret | raw bytes up to ret | first instruction | field accesses | calls / return |
|---|---:|---|---|---|---|
| 0x49e9a0 | 4, 0x49e9a0..0x49e9aa | 8b41048b4c24048b0488c20400 | mov eax, dword ptr [ecx + 4] (8b4104) | 1: [ecx+4], dword | 0 calls; ret 4 |
| 0x49ea00 | 4, 0x49ea00..0x49ea0a | 8b41048b4c24048b0488c20400 | mov eax, dword ptr [ecx + 4] (8b4104) | 1: [ecx+4], dword | 0 calls; ret 4 |

Each pair is identical in body bytes, instruction count, field-access count, first instruction, call count and return convention. The difference is between the slot-1 comparison body (26 rows, three dword field accesses, callee-saved pushes, return 4) and the slot-6 comparison body (4 rows, one dword field access, no pushes, return 4). Thus the collisions are real shared implementations at slot granularity, not evidence that slot 1 and slot 6 have the same body or that the six vtable pairs are one type.

## Direct-caller table

Global operand match set: addresses equal to one of the four stores or any address in the four containing function ranges. Matching direct calls: 1.

| call site | bytes | target | target store site | following window |
|---|---|---|---|---|
| 0x49dbde | e8ed100000 | 0x49ecd0 | 0x49eceb, range 0x49eccb..0x49ed2a | 0x49dbe3 lea ecx,[esi+0x34]; 0x49dbe6 call 0x7b4620; 0x49dbeb lea ecx,[esi+0x38]; 0x49dbee call 0x7b4620; 0x49dbf3 add esi,0x4c; 0x49dbf6 dec ebx |

| install site | stored vptr | containing function | direct callers into containing function |
|---|---|---|---|
| 0x49eceb | 0x7e5c04 | 0x49eccb..0x49ed2a | 1: 0x49dbde -> 0x49ecd0 |
| 0x49ee16 | 0x7e5c24 | 0x49ee06..0x49ee56 | 0 |
| 0x49efa6 | 0x7e5c24 | 0x49ef9b..0x49efe6 | 0 |
| 0x49eff6 | 0x7e5c04 | 0x49efe9..0x49f036 | 0 |

Every installer begins with push esi / mov esi, ecx. The 0x49ee16 body additionally reads dword ptr [esi+4] before the store; 0x49efa6 and 0x49eff6 have the identical five-row prefix. The 0x49eceb body has a different prefix: mov eax,[esp+4], push esi, mov esi,ecx, test eax,eax, and two byte-field writes before the store. These are distinct caller contexts, not one common direct call chain.

Static-corpus limitation: three installers have zero direct callers in insn.tsv. The exact missing evidence is any call instruction encoding whose operand resolves to an address inside 0x49ee06..0x49ee56, 0x49ef9b..0x49efe6 or 0x49efe9..0x49f036; none exists in the 1,392,706-row corpus. The corpus also cannot identify virtual or indirect dispatch to these installers, so no claim is made about runtime reachability, object identity or vtable selection.

## PE anchors and negative control

PE layout: ImageBase 0x400000, section .text at RVA 0x1000, raw offset 0x1000. Mapped file offset for each target equals the low 24-bit address value in this PE.

| target | tag | offset | first 24 bytes |
|---|---|---|---|
| 0x49ea30 | slot body | 0x9ea30 | 53568b7108578b7c24103b7708752733d285f67e198b4104 |
| 0x49eb50 | slot body | 0x9eb50 | 53568b7108578b7c24103b7708752733d285f67e198b4104 |
| 0x49e9a0 | slot body | 0x9e9a0 | 8b41048b4c24048b0488c2040090909053568bf133db8b46 |
| 0x49ea00 | slot body | 0x9ea00 | 8b41048b4c24048b0488c204009090908bc133c989088948 |
| 0x49eceb | store site | 0x9eceb | c706045c7e0074208b4c240c85c97405894e04eb13c1e002 |
| 0x49ee16 | store site | 0x9ee16 | c706245c7e0085c074178a4e0d84c9741050e8109d320083 |
| 0x49efa6 | store site | 0x9efa6 | c706245c7e0085c074178a4e0d84c9741050e8809b320083 |
| 0x49eff6 | store site | 0x9eff6 | c706045c7e0085c074178a4e0d84c9741050e8309b320083 |

The negative control reads 24 bytes at each mapped offset + 1; all eight differ from the aligned read, SAME=0 for every target. This confirms the anchors are alignment-sensitive and not slide artifacts.

## Controls and hashes

TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, matches expected.
TSV rows: 1392706, matches expected.
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches expected.
PE ImageBase: 0x400000, matches expected.
Positive 0x49ea30: push ebx, raw 53, match flag 1.
Positive 0x49e9a0: mov eax, dword ptr [ecx + 4], raw 8b4104, match flag 1.
Positive store 0x49ee16: TSV raw c706245c7e00, PE first 6 bytes c706245c7e00, flags 1 and 1.
Positive store 0x49eff6: TSV raw c706045c7e00, PE first 6 bytes c706045c7e00, flags 1 and 1.
POS_ALL: 1.
Result sha256: c38d0c318c0fcba2f457f460d3eea7b0bdda3fc29978e855d0584b5730df88fe, computed over all emitted result lines before the sha line and printed as the last line of result.txt.
Files are LF only: evidence.py has zero CR and zero backticks; result.txt has zero CR and zero backticks; this summary has zero CR and zero backticks.
