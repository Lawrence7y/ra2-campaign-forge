# R323 Card B Summary - vptr array consumption in random-map cache routine

## Verdict

H1: static evidence shows a vptr-derived indirect call in the caller chain and a concrete write pattern tying the 0x140 buffers to WIN32_FIND_DATAA data.

## Where the vptr array is consumed

Consumption is inside routine 0x595ce0 itself, reached from its sole direct caller at 0x596274:

- 0x595d5f call dword ptr [eax + 8] where eax = dword ptr [esp + 0x20] is the DynamicVectorClass object whose vptr was set to 0x7ed94c at 0x595cf4. Slot +8 resolves to vfunc 0x005aca60.
- 0x595dc2 call dword ptr [edx + 8] where edx = dword ptr [esp + 0x18] is the same vptr source (0x7ed94c), slot +8 again 0x005aca60.
- 0x595f5f call dword ptr [eax + 8] in the cleanup path where the object's vptr was reset to base 0x7ed92c at 0x595f89, slot +8 also 0x005aca60.

The caller body 0x595fb0..0x5962ff (first c3 ret at 0x5962ff) has five indirect calls, but none of them is vptr-indexed from the 0x7ed94c array:

- 0x5961bd call [edx] with edx loaded from [ecx] at 0x5961b9; ecx seeded by mov ecx, [0xabe154] at 0x596187 (global object, not the 0x595ce0 array).
- 0x596249 call [0x7e1208] FindFirstFileA IAT
- 0x59625a call [0x7e1108] CreateDirectoryA IAT
- 0x59626e call [0x7e1104] CopyFileA IAT
- 0x5962b0 call [eax] with eax loaded from [ecx] at 0x5962ac, same global object lineage.

## What the three 0x140 allocations hold

All three push 0x140 sites in 0x595ce0 (0x595d04, 0x595d78, 0x595ddb) allocate 0x140-byte buffers via call 0x7c8e17 and pass them as the WIN32_FIND_DATAA output buffer to FindFirstFileA (IAT 0x7e1208) or FindNextFileA (IAT 0x7e120c). The returned buffer pointers are stored into the vector's pointer array [ecx + eax*4] at 0x595d75 / 0x595dd8, and later dereferenced to read WIN32_FIND_DATAA fields at displacements +4, +8, +0xc, +0x10, +0x14, +0x18.

Therefore the three 0x140 buffers are WIN32_FIND_DATAA record buffers, not pointer arrays. The pointer array is the separate vector store.

## Exact counts

- corpus rows: 1392706
- token 0x7ed94c hits: 1 (0x595cf4)
- token 0x7ed92c hits: 4 (0x595f89, 0x5ad436, 0x5ad486, 0x5ada08)
- token 0x82bb0c hits: 1 (0x595d1c)
- token 0x829abc hits: 16
- token 0x82bb24 hits: 38
- raw-rel32 E8 in-edges into 0x595ce0: 1 (source 0x596274)
- raw-rel32 E8 in-edges into 0x596274: 0
- raw-rel32 E9 in-edges into either: 0
- strict caller body rows retained: 223
- focus segments printed: 10 (call sites, indirect calls, string refs; cap 256 rows each)
- indirect calls in caller body: 5
- push 0x140 sites: 3
- PE bounded reads of 32 bytes: 8 anchors
- import IAT resolutions: FindFirstFileA 0x7e1208, FindNextFileA 0x7e120c, CreateDirectoryA 0x7e1108, CopyFileA 0x7e1104, FindClose 0x7e1300
- result.txt: 701 lines, CR 0, backticks 0

## Anchors

- 0x82bb0c: rmccache\*.mmp (FindFirstFileA search pattern)
- 0x829abc: RandMap.img
- 0x82bb24: RandomMap
- 0x82bb1c: rmccache
- 0x82bb30: .mmp
- 0x82bb38: rmccache\
- 0x885780: UTF-16 FUI:... path string

## Symbols

- 0x007ED94C: ?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@, vtable slot count 7, vfuncs 005AD480, 005ACA60, 005ACBE0, 005AC4C0, 005ACC90, 005AC4F0, 005AC510; bases include ?$VectorClass@PAU_WIN32_FIND_DATAA@@.
- 0x007ED92C: ?$VectorClass@PAU_WIN32_FIND_DATAA@@, vtable slot count 7, vfuncs 005AD430, 005ACA60, 005ACAA0, 005ACB50, 005ACB80, 005ACBC0, 005AC510.

## Controls

- known real edge 0x596274 -> 0x595ce0 present: PASS
- fake 0x595ce1 exact E8 in-edges: 0 (PASS)
- fake 0x7ed94d exact operand-token hits: 0 (PASS)
- helper entries decode in TSV: PASS (468 rows retained in bounded windows)
- PE anchors return 32 bytes: PASS
- symbols.json parses: PASS (988 classes)
- imports resolve: PASS
- result.txt zero CR and zero backticks: PASS

## Hashes

- PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- symbols: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Turn count

Requested budget: 80 turns. Actual turns consumed by this executor for the evidence pass: approximately 24 tool-turns including probe, script authoring, one-pass evidence run, and control verification. Delivered as soon as a reproducible result existed.

## Scope

No runtime claim. No filename existence claim. No callback identity beyond static evidence. All conclusions derive from bounded PE reads, the decoded TSV, and symbols.json only.
