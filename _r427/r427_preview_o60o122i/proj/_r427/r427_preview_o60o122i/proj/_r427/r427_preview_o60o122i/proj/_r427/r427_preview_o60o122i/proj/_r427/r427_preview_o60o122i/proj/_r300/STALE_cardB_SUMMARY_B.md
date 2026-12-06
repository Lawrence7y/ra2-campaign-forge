# S305-R37-B SUMMARY (executor hy4, Card B)

## VERDICT: H2

H1 is rejected. Neither strict callee body at 0x7d107d or 0x7d0f45 writes both shared globals 0xb78bc0 and 0xb78bbc, and neither writes either one. Every absolute write to those two globals in the entire corpus is located in the caller 0x7c970c or its immediately following code, not in the two callees.

## Exact counts (from result.txt)

- TSV rows: 1392706
- Rows whose operands contain either real global: 16 (0xb78bc0: 10, 0xb78bbc: 6)
- Distinct absolute writer addresses for the two globals: 5
  - 0x7c9761 writes 0xb78bc0 (mov dword ptr [0xb78bc0], eax)
  - 0x7c976c writes 0xb78bbc (mov dword ptr [0xb78bbc], ecx)
  - 0x7c9778 writes 0xb78bbc (add dword ptr [0xb78bbc], 4)
  - 0x7c97a9 writes 0xb78bc0 (mov dword ptr [0xb78bc0], eax)
  - 0x7c97c5 writes 0xb78bbc (mov dword ptr [0xb78bbc], eax)
- Writer addresses inside 0x7d107d strict body: 0
- Writer addresses inside 0x7d0f45 strict body: 0
- Global writes by backend 0x7cf6b1: 0; by backend 0x7cf77f: 0
- 0x7c970c body summary: 37 rows, 5 E8 out-edges, 0 E9, 0 IAT indirect calls, absolute writes to 0xb78bc0 = 1 and to 0xb78bbc = 2
- 0x7d107d strict body: 27 rows, 4 E8 out-edges, 0 E9, 1 IAT indirect call, 0 sub esp, 0 push immediate, 0 global writes
- 0x7d0f45 strict body: 125 rows, 13 E8 out-edges, 3 E9, 2 IAT indirect calls, 0 sub esp, 0 push immediate, 0 global writes

## Direct out-edges (decisive)

- 0x7c970c calls 0x7d107d at 0x7c9718 and 0x7c9736, and calls 0x7d0f45 at 0x7c9745. All writes to the two globals are in this caller and following code, not in the callees.
- 0x7d107d E8 targets: 0x7cd9f5, 0x7cf7bd, 0x7cda56, 0x7cda56.
- 0x7d0f45 E8 targets: 0x7c9430, 0x7c93e8, 0x7cd9f5, 0x7cf7bd, 0x7cffc8, 0x7cfb13, 0x7d0a20, 0x7cf7e8, 0x7d0a20, 0x7cf7e8, 0x7cda56, 0x7cda56, 0x7d06e8. E9 targets: 0x7d1078, 0x7d1078, 0x7d0f6e.

## Resolved IAT APIs (from PE import table)

- 0x7d107d: 0x7e12a0 -> KERNEL32.dll!HeapSize
- 0x7d0f45: 0x7e1278 -> KERNEL32.dll!HeapAlloc; 0x7e12a4 -> KERNEL32.dll!HeapReAlloc
- Backend 0x7cf6b1: 0x7e1298 -> KERNEL32.dll!HeapCreate; 0x7e1190 -> KERNEL32.dll!HeapDestroy
- Backend 0x7cf77f: 0x7e1278 -> KERNEL32.dll!HeapAlloc

The callees do invoke Win32 heap APIs, but the shared globals are not written inside their strict bodies. Because no absolute write to either global occurs in those bodies, the question of classifying those writes as global allocation-list update versus runtime counter or cached-handle update does not arise for these two callees. No runtime value, object identity, or dynamic behavior is claimed.

## PE anchors (image base 0x400000, file offsets, first 16 bytes)

- 0x7d107d at file offset 0x3d107d: 566a09e870c9ffff8b74240c56e82ee7
- 0x7d0f45 at file offset 0x3d0f45: 558bec538b5d08565785db750eff750c
- 0x7cf6b1 at file offset 0x3cf6b1: 33c06a003944240868001000000f94c0
- 0x7cf77f at file offset 0x3cf77f: 68400100006a00ff359c8bb700ff1578
- 0x7c970c at file offset 0x3c970c: 56e8af270000ff35c08bb700e8607900

## Controls

- Real globals present: 0xb78bc0 yes (10 hits), 0xb78bbc yes (6 hits)
- Fake globals zero exact operand hits: 0xb78bc1 = 0, 0xb78bbd = 0
- Both target entries decode: 0x7d107d first row 56 push esi; 0x7d0f45 first row 55 push ebp
- Result file CR count: 0; backtick count: 0
- evidence.py CR count: 0; backtick count: 0

## Hashes

- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches card)
- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches card)

## Turn count

Requested budget 80 turns; actual executor turns used: 15 (recon 1, script authoring 1, initial run 1, summary extraction 1, diagnosis 1, edits 4, reruns 4, summary 1). Delivered early because a reproducible result was reached.

## Artifacts

- _r300/cardB/evidence.py
- _r300/cardB/result.txt
- _r300/cardB/SUMMARY_B.md
