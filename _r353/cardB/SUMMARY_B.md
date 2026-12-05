# S353 R353 Card B Summary

- VERDICT: H2
- Exact body range: 0x7ca090 to 0x7ca1ee (first c3 ret)
- Body row count: 113
- Requested budget: 80 turns
- Actual turns: see executor report (approximately 12 tool-call turns including reconnaissance, script write/fixes and verification)

## Hashes and controls
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=True
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True
- Physical lines 1392706 expected 1392706 match=True
- Parse failures 0
- Fake controls pass=207 fail=0
- Byte agreement pass=207 fail=0
- All controls ok: True

## Call graph
- Direct E8 rows in body: 1 (addr 0x7ca1d8 -> 0xf07d1e7e, jump-table data, not a call)
- Indirect FF calls in body: 0
- IAT slots in body: 0
- IAT release calls: 0
- Direct calls to release family: 0
- Corpus E8 call sites of 0x7ca090: 188

## Push and branch table
- Push rows in body: 5 (none precede a real call; no real calls in body)
- Branch rows in body: 22
- Edges feeding 0x7cf7e8 / 0x7c93e8 / 0x7cf7bd / 0x7cd9f5 / 0x7cda56: NONE

## Store table
- object_field_pointer_relative: 18
- stack_local: 0
- global_absolute: 0
- table_based: 0
- other: 0

## IAT resolution
- Release-family imports present in PE: 10
- 0x7e1210 KERNEL32.dll FreeConsole hint=177
- 0x7e1224 KERNEL32.dll FreeLibrary hint=180
- 0x7e1254 KERNEL32.dll GetDiskFreeSpaceA hint=256
- 0x7e127c KERNEL32.dll HeapFree hint=415
- 0x7e1290 KERNEL32.dll VirtualFree hint=703
- 0x7e12f0 KERNEL32.dll FreeEnvironmentStringsA hint=178
- 0x7e12f4 KERNEL32.dll FreeEnvironmentStringsW hint=179
- 0x7e1340 KERNEL32.dll LocalFree hint=460
- 0x7e1348 KERNEL32.dll TlsFree hint=675
- 0x7e1364 OLEAUT32.dll SysFreeString hint=None
- None referenced by the 0x7ca090 body

## Verdict basis
- Static bytes only. No runtime claim, no branch-taken claim, no claim an object is freed.
- Verdict: H2
