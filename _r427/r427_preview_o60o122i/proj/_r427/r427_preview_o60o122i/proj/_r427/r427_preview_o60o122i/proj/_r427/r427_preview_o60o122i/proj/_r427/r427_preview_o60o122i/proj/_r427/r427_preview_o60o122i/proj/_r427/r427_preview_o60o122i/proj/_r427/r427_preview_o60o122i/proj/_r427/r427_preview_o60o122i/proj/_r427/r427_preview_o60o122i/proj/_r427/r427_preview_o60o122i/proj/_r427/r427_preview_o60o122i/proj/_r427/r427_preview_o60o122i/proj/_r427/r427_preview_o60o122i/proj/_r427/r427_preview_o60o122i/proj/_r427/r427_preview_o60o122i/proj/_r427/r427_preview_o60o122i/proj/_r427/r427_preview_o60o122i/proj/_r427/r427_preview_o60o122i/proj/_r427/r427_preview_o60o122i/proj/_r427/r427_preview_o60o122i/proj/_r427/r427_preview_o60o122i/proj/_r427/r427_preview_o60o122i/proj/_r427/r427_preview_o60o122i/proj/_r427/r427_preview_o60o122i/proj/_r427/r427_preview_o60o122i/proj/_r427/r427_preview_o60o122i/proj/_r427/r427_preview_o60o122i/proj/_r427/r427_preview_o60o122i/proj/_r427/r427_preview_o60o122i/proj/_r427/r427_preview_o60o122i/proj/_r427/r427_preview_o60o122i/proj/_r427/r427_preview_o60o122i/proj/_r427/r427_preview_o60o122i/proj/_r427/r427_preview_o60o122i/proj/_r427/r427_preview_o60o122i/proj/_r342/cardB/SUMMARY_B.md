# S342 R342 Card B Summary

VERDICT: H1

The ret-bounded body containing 0x7cd868 is a single large CRT-startup function at 0x7cd80f..0x7cd90b (81 instructions). It contains exactly one direct call to 0x7cf6b1. The body containing 0x7cf6b1 spans 0x7cf6b1..0x7cf6e8 (17 instructions), contains exactly one direct E8 call (to 0x7cf77f), and two IAT-indirect calls: HeapCreate at 0x7e1298 and HeapDestroy at 0x7e1190. The 0x7cf77f body makes one IAT-indirect call: HeapAlloc at 0x7e1278. PE import resolution identifies every called IAT as a KERNEL32 heap/process API. No vtable-literal pattern, no object-style field write, and no non-stack register dereference occurs in either the caller body or the wrapper body. The byte-level E8 displacements decode exactly to 0x7cf6b1 (rel32 7748) and 0x7cf77f (rel32 169), and match the TSV rows. This is consistent with a single CRT-startup heap-initialization chain. The evidence does not show a second object-initialization or game-state role in this chain.

STATIC SCOPE: This verdict is a static structural conclusion from ret boundaries, direct edges, IAT import identities, and byte anchors only. It makes no claim about runtime execution order or dynamic state.

EXACT COUNTS
- Caller body 0x7cd80f..0x7cd90b: 81 instructions, 1 ret, 13 direct E8/E9 edges, 1 call to 0x7cf6b1, 12 memory-write operands (all stack locals or absolute globals), 0 vtable-literal writes, 0 object-style field writes, 0 non-stack register dereferences.
- Wrapper body 0x7cf6b1..0x7cf6e8: 17 instructions, 1 ret, 1 direct E8 edge (to 0x7cf77f), 2 IAT-indirect calls, 0 vtable-literal writes, 0 object-style field writes.
- Allocator body 0x7cf77f..0x7cf79b: 1 IAT-indirect call (HeapAlloc), contains jne at 0x7cf799 and ret at 0x7cf79b.
- Called IAT addresses in the two bodies plus 0x7e1278: 7 total, all resolved.
- TSV rows: 1392706; window rows kept by bounded pass: 476.
- Scalar absolute global stores: 7 (caller: 0xb781d4, 0xb781d0, 0xb781cc, 0xb781c8, 0xb78ba8, 0xb78228; wrapper: 0xb78b9c).

BODY BOUNDS
- Caller: 0x7cd80f .. 0x7cd90b
- Wrapper: 0x7cf6b1 .. 0x7cf6e8
- Allocator: 0x7cf77f .. 0x7cf79b

IMPORT IDENTITIES
- 0x7e1190 KERNEL32.dll HeapDestroy
- 0x7e1240 KERNEL32.dll GetModuleHandleA
- 0x7e1264 KERNEL32.dll GetStartupInfoA
- 0x7e1278 KERNEL32.dll HeapAlloc
- 0x7e1280 KERNEL32.dll GetCommandLineA
- 0x7e1288 KERNEL32.dll GetVersion
- 0x7e1298 KERNEL32.dll HeapCreate

PE ANCHORS (16 bytes each, file offsets; image base 0x400000)
- 0x7cd868 offset 0x3cd868 bytes e8441e00005985c075086a1ce8c30000 ; E8 rel32 7748 -> 0x7cf6b1
- 0x7cf6b1 offset 0x3cf6b1 bytes 33c06a003944240868001000000f94c0
- 0x7cf6d1 offset 0x3cf6d1 bytes e8a900000085c0750fff359c8bb700ff ; E8 rel32 169 -> 0x7cf77f
- 0x7cf77f offset 0x3cf77f bytes 68400100006a00ff359c8bb700ff1578

CONTROLS
- TSV sha256 matches expected: True
- PE sha256 matches expected: True
- Row count 1392706 matches: True
- Four anchor rows unique (count 1 each): True
- Fake addresses 0x7cd869, 0x7cf6b2, 0x7cf6d2, 0x7cf780 have zero exact rows: True
- PE anchor bytes match TSV bytes at all four anchors: True
- Positive control: 0x7cf77f body contains jne at 0x7cf799 and ret at 0x7cf79b: True
- Negative control: no vtable-literal pattern (c705 with 0xb7xxxxx literal, or 890d pointer store into 0xb7xxxxx) in either body: True (count 0)
- Object-style field writes in either body: 0; non-stack register dereferences: 0

HASHES
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

TURNS
- Requested: 80
- Actual: 12 turns used to reach verdict (including environment/hash checks, two bounded exploratory reads, script authoring, and five fix/rerun cycles). Reproducible evidence exists; delivered early.
