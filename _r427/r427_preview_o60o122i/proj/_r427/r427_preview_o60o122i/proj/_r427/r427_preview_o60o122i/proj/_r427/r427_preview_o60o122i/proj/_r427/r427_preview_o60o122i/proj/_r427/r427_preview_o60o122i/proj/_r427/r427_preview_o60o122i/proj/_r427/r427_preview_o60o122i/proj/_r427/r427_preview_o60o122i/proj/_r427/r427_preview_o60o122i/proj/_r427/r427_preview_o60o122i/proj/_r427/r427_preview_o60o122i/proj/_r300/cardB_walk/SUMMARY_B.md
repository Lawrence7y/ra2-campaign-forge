# R300-B SUMMARY — descriptor-walk question

## Verdict

**WALK_VERDICT SHARED_DESCRIPTOR_WALK** (H1 true, with a distinguishing detail noted below).

Both `0x7cf6ed` (cleanup) and `0x7cf7e8` (free path) contain a descriptor walk over the same
16-descriptor global heap table at `0x14` stride, using the `+0xc` handle field and a heap-API
tail, so together they implement the table lifecycle.

`0x7cf6ed` walks the entire table: bounds the loop against global `0xb78b94`, advances
`esi` by `0x14`, reads descriptors via `lea esi,[eax+0xc]` and fields `push [esi]` (`+0xc`) /
`push [esi+4]` (`+0x10`), and terminates with `HeapFree` (IAT `0x7e127c`) plus `HeapDestroy`
(IAT `0x7e1190`) on globals `0xb78b98`/`0xb78b9c`.

`0x7cf7e8` frees a single descriptor. Its entry manages the argument descriptor's free lists
(`[ecx+0xc]`/`[ecx+0x10]`, `shr esi,0xf`, `imul ecx,0x204`, `lea ...,+0x144`), and its tail
`0x7cfa14`-`0x7cfb03` walks the **same global table**: reads `b78b90`/`b78b8c`/`b78b94`/
`b78b98`/`b78b9c`, computes the table end as `lea eax,[eax+eax*4]; shl eax,2` (idx*0x14) at
`0x7cfabd`/`0x7cfac0`, frees `descriptor+0xc` via `HeapFree` (IAT `0x7e127c`) at `0x7cfaac`,
then updates `b78b94`/`b78b8c`/`b78b90` (count and base/current).

Distinguishing detail: only `0x7cf6ed` reaches `HeapDestroy`; `0x7cf7e8`'s heap-API tail is
`HeapFree`/`VirtualFree`. The `+0x10` span field is explicit in `0x7cf6ed` and used in the
`0x7cf7e8` entry; the `0x7cf7e8` tail uses `+0xc` and the `idx*0x14` end computation.

## Key measured evidence

- `0x7cf70f` loop: `push [esi]` (`+0xc`), `push [esi+4]` (`+0x10`), `add esi,0x14`, `inc ebx`,
  `cmp ebx,[0xb78b94]`, `jl 0x7cf70f`; tail `HeapFree`/`HeapDestroy`.
- `0x7cfabd` `lea eax,[eax+eax*4]` + `0x7cfac0` `shl eax,2` = end pointer at `idx*0x14`;
  `0x7cfa97` `push [eax+0xc]` then `call [0x7e127c]` (HeapFree); `0x7cfae7` `sub eax,0x14`.
- IAT resolution: `0x7e1190=KERNEL32.HeapDestroy`, `0x7e1278=HeapAlloc`,
  `0x7e127c=HeapFree`, `0x7e1290=VirtualFree`, `0x7e1298=HeapCreate`.
- Direct callers: `0x7cf7e8` has 3 (`0x7c9406`,`0x7d0fd8`,`0x7d101c`);
  `0x7cf7bd` has 3 (`0x7c93f9`,`0x7d0f88`,`0x7d108a`); `0x7cf6ed` has 0 direct E8 callers.
- All 323 cited instruction addresses PE-byte-verified with 0 mismatches; all controls PASS.

## Checksums

| artifact | sha256 |
| --- | --- |
| binary | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 |
| evidence.py | 513bf688e7e09611b8c2de7c34d939049c1ed5d6b9386d8ff0680941c3e45f5f |
| result.txt | baab1e732c3d5ae0ffcb212396123c876eaecefed4bc11770978b1316d5a2fd9 |

Full bodies, stride/global/IAT tables and SELFCHECK are in `result.txt`.
