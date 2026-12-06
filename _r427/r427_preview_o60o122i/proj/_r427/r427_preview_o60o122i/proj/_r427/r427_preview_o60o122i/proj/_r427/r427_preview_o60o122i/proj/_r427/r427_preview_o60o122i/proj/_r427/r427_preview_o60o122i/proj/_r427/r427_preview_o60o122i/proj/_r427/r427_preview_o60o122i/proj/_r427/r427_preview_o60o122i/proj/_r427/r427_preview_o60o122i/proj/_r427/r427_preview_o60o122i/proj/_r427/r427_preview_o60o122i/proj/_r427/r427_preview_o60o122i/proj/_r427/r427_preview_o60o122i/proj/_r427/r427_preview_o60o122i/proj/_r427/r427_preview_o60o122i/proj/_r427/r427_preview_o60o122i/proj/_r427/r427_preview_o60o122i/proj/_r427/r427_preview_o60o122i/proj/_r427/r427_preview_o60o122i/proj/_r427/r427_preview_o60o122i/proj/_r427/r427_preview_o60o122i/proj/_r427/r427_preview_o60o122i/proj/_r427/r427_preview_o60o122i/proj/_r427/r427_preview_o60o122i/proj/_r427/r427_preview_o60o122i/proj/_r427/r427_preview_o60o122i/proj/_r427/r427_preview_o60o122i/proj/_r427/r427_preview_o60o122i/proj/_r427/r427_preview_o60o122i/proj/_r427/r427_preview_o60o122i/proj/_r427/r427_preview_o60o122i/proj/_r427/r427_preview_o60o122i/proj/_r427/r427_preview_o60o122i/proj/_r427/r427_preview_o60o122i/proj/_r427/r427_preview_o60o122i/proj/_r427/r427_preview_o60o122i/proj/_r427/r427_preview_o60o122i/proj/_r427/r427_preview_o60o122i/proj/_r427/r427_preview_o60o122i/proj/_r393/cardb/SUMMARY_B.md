# SUMMARY_B.md - S393 R393 Card B

- Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free
- Harness turns used: **8** (card read=1, authoring=2, run=3, diagnostics=4-5, patches/reruns=6-7, final verify=8)
- Verdict: **H1**
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (control MATCH)
- ImageBase 0x400000; .text VA 0x401000 raw 0x1000 rsize 0x3e0000; .rdata VA 0x7e1000 raw 0x3e1000 rsize 0x31000; .data VA 0x812000 raw 0x412000 rsize 0x6c000; control MATCH
- BSS tail: 0xb78a80/0xb78b80 map into .data virtual tail beyond raw_size => no raw bytes (True); 0x87c2a8 maps into raw .data (True).

## Stride evidence
- `0x7d94c4`: flags={"and_1f": true, "div32": true, "lea_x8": true, "shl2_or_lea4": true}; final symbolic state={"eax": "mem[((mem[esp + 4] / 32) * 4) + 0xb78a80]", "ebx": "mem[esp + 0x14]", "ecx": "mem[esp + 4]", "esi": "((mem[esp + 4] & 31) + ((mem[esp + 4] & 31) * 8) << 2)", "edi": "((mem[esp + 4] / 32) * 4) + 0xb78a80"}
  - `3b 0d 80 8b b7 00` `cmp ecx, dword ptr [0xb78b80]`
  - `c1 f8 05` `sar eax, 5`
  - `8d 3c 85 80 8a b7 00` `lea edi, [eax*4 + 0xb78a80]`
  - `83 e0 1f` `and eax, 0x1f`
  - `8d 34 c0` `lea esi, [eax + eax*8]`
  - `c1 e6 02` `shl esi, 2`
- `0x7d96a8`: flags={"and_1f": true, "div32": true, "lea_x8": true, "shl2_or_lea4": true}; final symbolic state={"eax": "mem[((mem[esp + 4] / 32) * 4) + 0xb78a80] + ((mem[esp + 4] & 31) + ((mem[esp + 4] & 31) * 8) << 2) + 0xc", "ebx": "((mem[esp + 4] / 32) * 4) + 0xb78a80", "ecx": "(mem[esp + 4] / 32)", "esi": "(mem[((mem[esp + 4] / 32) * 4) + 0xb78a80] + ((mem[esp + 4] & 31) + ((mem[esp + 4] & 31) * 8) << 2))", "edi": "((mem[esp + 4] & 31) + ((mem[esp + 4] & 31) * 8) << 2)"}
  - `83 e0 1f` `and eax, 0x1f`
  - `c1 f9 05` `sar ecx, 5`
  - `8b 34 8d 80 8a b7 00` `mov esi, dword ptr [ecx*4 + 0xb78a80]`
  - `8d 1c 8d 80 8a b7 00` `lea ebx, [ecx*4 + 0xb78a80]`
  - `8d 3c c0` `lea edi, [eax + eax*8]`
  - `c1 e7 02` `shl edi, 2`
- `0x7d9707`: flags={"and_1f": true, "div32": true, "lea_x8": true, "shl2_or_lea4": true}; final symbolic state={"eax": "ebp - 0x1c", "ecx": "mem[((mem[esp + 4] / 32) * 4) + 0xb78a80]", "ebp": "esp", "esp": "(esp - 24)"}
  - `83 e0 1f` `and eax, 0x1f`
  - `c1 f9 05` `sar ecx, 5`
  - `8d 04 c0` `lea eax, [eax + eax*8]`
  - `8b 0c 8d 80 8a b7 00` `mov ecx, dword ptr [ecx*4 + 0xb78a80]`
  - `8d 44 81 0c` `lea eax, [ecx + eax*4 + 0xc]`
- `0x7cda56` full bytes: `55 8b ec 8b 45 08 ff 34 85 a8 c2 87 00 ff 15 ec 11 7e 00 5d c3`; 4-byte-stride push present: True
  - `ff 34 85 a8 c2 87 00` `push dword ptr [eax*4 + 0x87c2a8]`
  - `ff 15 ec 11 7e 00` `call dword ptr [0x7e11ec]`
- helper target refs: {"0x7d95bf": ["b78a80", "b78b80"], "0x7cd9f5": ["87c2a8"], "0x7cda56": ["87c2a8"], "0x7d5647": ["b78a80"], "0x7d9679": ["b78a80"], "0x7cd917": []}

## IAT
- `0x7e11e8` -> {"slot": "0x7e11e8", "resolved": false, "raw_dword": "0x0040f8d8", "points_to_iat": false}
- `0x7e11ec` -> {"slot": "0x7e11ec", "resolved": false, "raw_dword": "0x0040f8c0", "points_to_iat": false}
- `0x7e11f4` -> {"slot": "0x7e11f4", "resolved": false, "raw_dword": "0x0040f89c", "points_to_iat": false}
- `0x7e1318` -> {"slot": "0x7e1318", "resolved": false, "raw_dword": "0x00410f4c", "points_to_iat": false}
- `0x7e12c4` -> {"slot": "0x7e12c4", "resolved": false, "raw_dword": "0x00410dc0", "points_to_iat": false}
- `0x7e1200` -> {"slot": "0x7e1200", "resolved": false, "raw_dword": "0x0040f868", "points_to_iat": false}
- `0x7e11c0` -> {"slot": "0x7e11c0", "resolved": false, "raw_dword": "0x0040f9be", "points_to_iat": false}
- `0x87c2a0` -> {"slot": "0x87c2a0", "resolved": false, "raw_dword": "0x007cbded", "points_to_iat": false}

## Census
- disasm_lite 64KB chunks: total 1150117 instructions; 38 hits; by_target={"b78a80": 22, "b78b80": 16, "87c2a8": 0}; by_class={"READ": 17, "WRITE": 4, "LEA_ONLY": 6, "COMPARE": 11, "UNDECODABLE": 0}
- Byte-anchored crosscheck (raw disp32 in .text): {"b78a80": 38, "b78b80": 21, "87c2a8": 4}
- `0x7d2a79` 0xb78b80 `cmp esi, dword ptr [0xb78b80]` -> COMPARE
- `0x7d2a8b` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d2b30` 0xb78a80 `mov eax, dword ptr [eax*4 + 0xb78a80]` -> READ
- `0x7d2fe9` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d30d6` 0xb78b80 `cmp ebx, dword ptr [0xb78b80]` -> COMPARE
- `0x7d30e5` 0xb78a80 `lea edi, [eax*4 + 0xb78a80]` -> LEA_ONLY
- `0x7d3186` 0xb78a80 `mov dword ptr [0xb78a80], esi` -> WRITE
- `0x7d318c` 0xb78b80 `mov dword ptr [0xb78b80], 0x20` -> WRITE
- `0x7d31af` 0xb78a80 `mov eax, dword ptr [0xb78a80]` -> READ
- `0x7d31f4` 0xb78b80 `cmp dword ptr [0xb78b80], edi` -> COMPARE
- `0x7d3210` 0xb78b80 `add dword ptr [0xb78b80], 0x20` -> WRITE
- `0x7d3242` 0xb78b80 `cmp dword ptr [0xb78b80], edi` -> COMPARE
- `0x7d324c` 0xb78b80 `mov edi, dword ptr [0xb78b80]` -> READ
- `0x7d3281` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d32a6` 0xb78a80 `mov ecx, dword ptr [0xb78a80]` -> READ
- `0x7d330f` 0xb78b80 `push dword ptr [0xb78b80]` -> READ
- `0x7d3323` 0xb78a80 `mov esi, 0xb78a80` -> READ
- `0x7d3368` 0xb78b80 `cmp esi, 0xb78b80` -> COMPARE
- `0x7d5656` 0xb78a80 `lea edi, [eax*4 + 0xb78a80]` -> LEA_ONLY
- `0x7d763d` 0xb78b80 `cmp esi, dword ptr [0xb78b80]` -> COMPARE
- `0x7d764f` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d76f8` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d7758` 0xb78b80 `cmp eax, dword ptr [0xb78b80]` -> COMPARE
- `0x7d776e` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d93bc` 0xb78a80 `mov ebp, 0xb78a80` -> READ
- `0x7d9453` 0xb78b80 `cmp ebp, 0xb78b80` -> COMPARE
- `0x7d9475` 0xb78b80 `add dword ptr [0xb78b80], 0x20` -> WRITE
- `0x7d947c` 0xb78a80 `lea ecx, [ebx*4 + 0xb78a80]` -> LEA_ONLY
- `0x7d94c9` 0xb78b80 `cmp ecx, dword ptr [0xb78b80]` -> COMPARE
- `0x7d94d7` 0xb78a80 `lea edi, [eax*4 + 0xb78a80]` -> LEA_ONLY
- `0x7d9545` 0xb78b80 `cmp ecx, dword ptr [0xb78b80]` -> COMPARE
- `0x7d9553` 0xb78a80 `lea edi, [eax*4 + 0xb78a80]` -> LEA_ONLY
- `0x7d95c3` 0xb78b80 `cmp eax, dword ptr [0xb78b80]` -> COMPARE
- `0x7d95d6` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d968b` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d96b7` 0xb78a80 `mov esi, dword ptr [ecx*4 + 0xb78a80]` -> READ
- `0x7d96be` 0xb78a80 `lea ebx, [ecx*4 + 0xb78a80]` -> LEA_ONLY
- `0x7d9716` 0xb78a80 `mov ecx, dword ptr [ecx*4 + 0xb78a80]` -> READ

## Controls
- byte controls all match: True; shifted-VA alignment: True
- rel32 recomputed on 20 direct calls, all ok: True
- 0xdeadbeef: mapping=None, raw dword occurrences=0; fabricated symbol hits=0
- No gamemd.exe launch, no whole-text detail=True, no Card A read, no baseline/ledger edit; all writes under _r393/cardb.
- All statements are static byte-level observations; no runtime fact asserted.

Artifacts: `result.json`, `evidence.txt`, `SUMMARY_B.md` in `_r393/cardb/`.
