# S431-R431-C 静态取证 EVIDENCE

> 目标：0x89e410 全局槽写入链 / 0x7c8e17 返回值语义定型（t628 静态，禁用 gamemd 运行期）。

## 0. 运行元数据（占位字段供主会话回填）

- 实际轮次：实际轮次 21 / 耗时 250s / OVERTIME NO
- 耗时：实际轮次 21 / 耗时 250s / OVERTIME NO（脚本实测 wall = 12.00 s 见运行日志，EVIDENCE 先写占位；主会话以实测为准）
- OVERTIME：实际轮次 21 / 耗时 250s / OVERTIME NO
- 取证方式：单脚本一次性运行；粗扫 bytes.find / disasm_lite；单窗口 <=64KB；仅命中窗口开 detail=True；未对整段 .text 开 detail。

## 1. 镜像与段表 / 正反控锚点

- sha256(实测) = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256(期望) = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 MATCH = `True`
- ImageBase = 0x00400000

| Section | VA | VSize | RawSize | RawPtr | Characteristics |
|---|---|---|---|---|---|
| .text | 0x00401000 | 0x3DF38D | 0x3E0000 | 0x1000 | 0x60000020 |
| .rdata | 0x007E1000 | 0x30074 | 0x31000 | 0x3E1000 | 0x40000040 |
| .data | 0x00812000 | 0x367BE4 | 0x6C000 | 0x412000 | 0xC0000040 |
| .rsrc | 0x00B7A000 | 0x18128 | 0x19000 | 0x47E000 | 0x40000040 |
| .detour | 0x00B93000 | 0x2718 | 0x3000 | 0x497000 | 0xC0000040 |

- 0x47AC98 -> file off 0x7AC98
- 正控 0x47AC98 hex = `893510e48900` ; decode = `mov dword ptr [0x89e410], esi`
- 反控 0x47AC99 hex = `3510e48900eb` ; decode = `xor eax, 0x89e410`
- 正控是否 `mov [0x89e410],esi` = `True` ; 反控是否同一写 = `False`

## 2. 三处写站点 raw / detail / call 前 push 链

### 写站点 0x0047AC98

- 12B raw hex = `893510e48900eb6e8b0185c0`
- detail 首指令 = `mov dword ptr [0x89e410], esi` ; operands = MEM:[base=none disp=0x89E410], REG:esi
- 最近前置 `call 0x7C8E17` VA = 0x0047AC71 (call hex `e8a1e13400`) ; push 窗口对齐 adjust=0
- call 前 0x20 逐指令（VA | hex | mnemonic | op_str）：
  - `0x0047AC51 | 00b301e877d4 | add | byte ptr [ebx - 0x2b8817ff], dh`
  - `0x0047AC57 | 0200 | add | al, byte ptr [eax]`
  - `0x0047AC59 | 83f8ff | cmp | eax, -1`
  - `0x0047AC5C | 0f8eac000000 | jle | 0x47ad0e`
  - `0x0047AC62 | 8a0d14e48900 | mov | cl, byte ptr [0x89e414]`
  - `0x0047AC68 | 6a08 | push | 8`
  - `0x0047AC6A | 80c141 | add | cl, 0x41`
  - `0x0047AC6D | 884c2418 | mov | byte ptr [esp + 0x18], cl`
- call..site 链（VA | hex | mnemonic | op_str）：
  - `0x0047AC71 | e8a1e13400 | call | 0x7c8e17`
  - `0x0047AC76 | 8d542418 | lea | edx, [esp + 0x18]`
  - `0x0047AC7A | 8bf0 | mov | esi, eax`
  - `0x0047AC7C | 52 | push | edx`
  - `0x0047AC7D | e886a73500 | call | 0x7d5408`
  - `0x0047AC82 | 894604 | mov | dword ptr [esi + 4], eax`
  - `0x0047AC85 | c70600000000 | mov | dword ptr [esi], 0`
  - `0x0047AC8B | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410]`
  - `0x0047AC91 | 83c408 | add | esp, 8`
  - `0x0047AC94 | 85c9 | test | ecx, ecx`
  - `0x0047AC96 | 7508 | jne | 0x47aca0`
  - `0x0047AC98 | 893510e48900 | mov | dword ptr [0x89e410], esi`
  - `0x0047AC9E | eb6e | jmp | 0x47ad0e`

### 写站点 0x0047ACF6

- 12B raw hex = `893510e48900eb108b0185c0`
- detail 首指令 = `mov dword ptr [0x89e410], esi` ; operands = MEM:[base=none disp=0x89E410], REG:esi
- 最近前置 `call 0x7C8E17` VA = 0x0047ACCF (call hex `e843e13400`) ; push 窗口对齐 adjust=0
- call 前 0x20 逐指令（VA | hex | mnemonic | op_str）：
  - `0x0047ACAF | 5c | pop | esp`
  - `0x0047ACB0 | 0fbe4c2414 | movsx | ecx, byte ptr [esp + 0x14]`
  - `0x0047ACB5 | 83e941 | sub | ecx, 0x41`
  - `0x0047ACB8 | 85c9 | test | ecx, ecx`
  - `0x0047ACBA | 7e52 | jle | 0x47ad0e`
  - `0x0047ACBC | ba78000000 | mov | edx, 0x78`
  - `0x0047ACC1 | e80ad40200 | call | 0x4a80d0`
  - `0x0047ACC6 | 83f802 | cmp | eax, 2`
  - `0x0047ACC9 | 7543 | jne | 0x47ad0e`
  - `0x0047ACCB | 6a08 | push | 8`
  - `0x0047ACCD | b301 | mov | bl, 1`
- call..site 链（VA | hex | mnemonic | op_str）：
  - `0x0047ACCF | e843e13400 | call | 0x7c8e17`
  - `0x0047ACD4 | 8bf0 | mov | esi, eax`
  - `0x0047ACD6 | 8d442418 | lea | eax, [esp + 0x18]`
  - `0x0047ACDA | 50 | push | eax`
  - `0x0047ACDB | e828a73500 | call | 0x7d5408`
  - `0x0047ACE0 | 894604 | mov | dword ptr [esi + 4], eax`
  - `0x0047ACE3 | c70600000000 | mov | dword ptr [esi], 0`
  - `0x0047ACE9 | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410]`
  - `0x0047ACEF | 83c408 | add | esp, 8`
  - `0x0047ACF2 | 85c9 | test | ecx, ecx`
  - `0x0047ACF4 | 7508 | jne | 0x47acfe`
  - `0x0047ACF6 | 893510e48900 | mov | dword ptr [0x89e410], esi`
  - `0x0047ACFC | eb10 | jmp | 0x47ad0e`

### 写站点 0x0047AD79

- 12B raw hex = `893510e489005f5ec38b0185`
- detail 首指令 = `mov dword ptr [0x89e410], esi` ; operands = MEM:[base=none disp=0x89E410], REG:esi
- 最近前置 `call 0x7C8E17` VA = 0x0047AD56 (call hex `e8bce03400`) ; push 窗口对齐 adjust=0
- call 前 0x20 逐指令（VA | hex | mnemonic | op_str）：
  - `0x0047AD36 | 5d | pop | ebp`
  - `0x0047AD37 | 5b | pop | ebx`
  - `0x0047AD38 | 0f94c0 | sete | al`
  - `0x0047AD3B | 81c408010000 | add | esp, 0x108`
  - `0x0047AD41 | c3 | ret | `
  - `0x0047AD42 | 90 | nop | `
  - `0x0047AD43 | 90 | nop | `
  - `0x0047AD44 | 90 | nop | `
  - `0x0047AD45 | 90 | nop | `
  - `0x0047AD46 | 90 | nop | `
  - `0x0047AD47 | 90 | nop | `
  - `0x0047AD48 | 90 | nop | `
  - `0x0047AD49 | 90 | nop | `
  - `0x0047AD4A | 90 | nop | `
  - `0x0047AD4B | 90 | nop | `
  - `0x0047AD4C | 90 | nop | `
  - `0x0047AD4D | 90 | nop | `
  - `0x0047AD4E | 90 | nop | `
  - `0x0047AD4F | 90 | nop | `
  - `0x0047AD50 | 56 | push | esi`
  - `0x0047AD51 | 57 | push | edi`
  - `0x0047AD52 | 8bf9 | mov | edi, ecx`
  - `0x0047AD54 | 6a08 | push | 8`
- call..site 链（VA | hex | mnemonic | op_str）：
  - `0x0047AD56 | e8bce03400 | call | 0x7c8e17`
  - `0x0047AD5B | 57 | push | edi`
  - `0x0047AD5C | 8bf0 | mov | esi, eax`
  - `0x0047AD5E | e8a5a63500 | call | 0x7d5408`
  - `0x0047AD63 | 894604 | mov | dword ptr [esi + 4], eax`
  - `0x0047AD66 | c70600000000 | mov | dword ptr [esi], 0`
  - `0x0047AD6C | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410]`
  - `0x0047AD72 | 83c408 | add | esp, 8`
  - `0x0047AD75 | 85c9 | test | ecx, ecx`
  - `0x0047AD77 | 7509 | jne | 0x47ad82`
  - `0x0047AD79 | 893510e48900 | mov | dword ptr [0x89e410], esi`
  - `0x0047AD7F | 5f | pop | edi`
  - `0x0047AD80 | 5e | pop | esi`

## 3. 0x7C8E17 入口后 0x200 逐指令 / eax 定义 / ret

- 0x7C8E17 -> file off 0x3C8E17
- 解码指令数 = 191 ; 首指令 = `push 1`

| VA | hex | mnemonic | op_str |
|---|---|---|---|
| 0x007C8E17 | 6a01 | push | 1 |
| 0x007C8E19 | ff742408 | push | dword ptr [esp + 8] |
| 0x007C8E1D | e820060000 | call | 0x7c9442 |
| 0x007C8E22 | 59 | pop | ecx |
| 0x007C8E23 | 59 | pop | ecx |
| 0x007C8E24 | c3 | ret |  |
| 0x007C8E25 | 55 | push | ebp |
| 0x007C8E26 | 8bec | mov | ebp, esp |
| 0x007C8E28 | 8b4510 | mov | eax, dword ptr [ebp + 0x10] |
| 0x007C8E2B | 53 | push | ebx |
| 0x007C8E2C | 56 | push | esi |
| 0x007C8E2D | 57 | push | edi |
| 0x007C8E2E | 8d78ff | lea | edi, [eax - 1] |
| 0x007C8E31 | 8b4d0c | mov | ecx, dword ptr [ebp + 0xc] |
| 0x007C8E34 | 0faf7d14 | imul | edi, dword ptr [ebp + 0x14] |
| 0x007C8E38 | 03f9 | add | edi, ecx |
| 0x007C8E3A | 894d0c | mov | dword ptr [ebp + 0xc], ecx |
| 0x007C8E3D | 3bcf | cmp | ecx, edi |
| 0x007C8E3F | 774b | ja | 0x7c8e8c |
| 0x007C8E41 | 8bd8 | mov | ebx, eax |
| 0x007C8E43 | d1eb | shr | ebx, 1 |
| 0x007C8E45 | 7450 | je | 0x7c8e97 |
| 0x007C8E47 | 894510 | mov | dword ptr [ebp + 0x10], eax |
| 0x007C8E4A | 8bc3 | mov | eax, ebx |
| 0x007C8E4C | 83651001 | and | dword ptr [ebp + 0x10], 1 |
| 0x007C8E50 | 7503 | jne | 0x7c8e55 |
| 0x007C8E52 | 8d43ff | lea | eax, [ebx - 1] |
| 0x007C8E55 | 0faf4514 | imul | eax, dword ptr [ebp + 0x14] |
| 0x007C8E59 | 03450c | add | eax, dword ptr [ebp + 0xc] |
| 0x007C8E5C | 8bf0 | mov | esi, eax |
| 0x007C8E5E | 56 | push | esi |
| 0x007C8E5F | ff7508 | push | dword ptr [ebp + 8] |
| 0x007C8E62 | ff5518 | call | dword ptr [ebp + 0x18] |
| 0x007C8E65 | 59 | pop | ecx |
| 0x007C8E66 | 85c0 | test | eax, eax |
| 0x007C8E68 | 59 | pop | ecx |
| 0x007C8E69 | 7428 | je | 0x7c8e93 |
| 0x007C8E6B | 7d10 | jge | 0x7c8e7d |
| 0x007C8E6D | 2b7514 | sub | esi, dword ptr [ebp + 0x14] |
| 0x007C8E70 | 837d1000 | cmp | dword ptr [ebp + 0x10], 0 |
| 0x007C8E74 | 8bfe | mov | edi, esi |
| 0x007C8E76 | 750d | jne | 0x7c8e85 |
| 0x007C8E78 | 8d43ff | lea | eax, [ebx - 1] |
| 0x007C8E7B | eb0a | jmp | 0x7c8e87 |
| 0x007C8E7D | 8b4514 | mov | eax, dword ptr [ebp + 0x14] |
| 0x007C8E80 | 03f0 | add | esi, eax |
| 0x007C8E82 | 89750c | mov | dword ptr [ebp + 0xc], esi |
| 0x007C8E85 | 8bc3 | mov | eax, ebx |
| 0x007C8E87 | 397d0c | cmp | dword ptr [ebp + 0xc], edi |
| 0x007C8E8A | 76b5 | jbe | 0x7c8e41 |
| 0x007C8E8C | 33c0 | xor | eax, eax |
| 0x007C8E8E | 5f | pop | edi |
| 0x007C8E8F | 5e | pop | esi |
| 0x007C8E90 | 5b | pop | ebx |
| 0x007C8E91 | 5d | pop | ebp |
| 0x007C8E92 | c3 | ret |  |
| 0x007C8E93 | 8bc6 | mov | eax, esi |
| 0x007C8E95 | ebf7 | jmp | 0x7c8e8e |
| 0x007C8E97 | 85c0 | test | eax, eax |
| 0x007C8E99 | 74f1 | je | 0x7c8e8c |
| 0x007C8E9B | ff750c | push | dword ptr [ebp + 0xc] |
| 0x007C8E9E | ff7508 | push | dword ptr [ebp + 8] |
| 0x007C8EA1 | ff5518 | call | dword ptr [ebp + 0x18] |
| 0x007C8EA4 | f7d8 | neg | eax |
| 0x007C8EA6 | 1bc0 | sbb | eax, eax |
| 0x007C8EA8 | 59 | pop | ecx |
| 0x007C8EA9 | f7d0 | not | eax |
| 0x007C8EAB | 23450c | and | eax, dword ptr [ebp + 0xc] |
| 0x007C8EAE | 59 | pop | ecx |
| 0x007C8EAF | ebdd | jmp | 0x7c8e8e |
| 0x007C8EB1 | cc | int3 |  |
| 0x007C8EB2 | cc | int3 |  |
| 0x007C8EB3 | cc | int3 |  |
| 0x007C8EB4 | cc | int3 |  |
| 0x007C8EB5 | cc | int3 |  |
| 0x007C8EB6 | cc | int3 |  |
| 0x007C8EB7 | cc | int3 |  |
| 0x007C8EB8 | cc | int3 |  |
| 0x007C8EB9 | cc | int3 |  |
| 0x007C8EBA | cc | int3 |  |
| 0x007C8EBB | cc | int3 |  |
| 0x007C8EBC | cc | int3 |  |
| 0x007C8EBD | cc | int3 |  |
| 0x007C8EBE | cc | int3 |  |
| 0x007C8EBF | cc | int3 |  |
| 0x007C8EC0 | 8b442408 | mov | eax, dword ptr [esp + 8] |
| 0x007C8EC4 | 8b4c2410 | mov | ecx, dword ptr [esp + 0x10] |
| 0x007C8EC8 | 0bc8 | or | ecx, eax |
| 0x007C8ECA | 8b4c240c | mov | ecx, dword ptr [esp + 0xc] |
| 0x007C8ECE | 7509 | jne | 0x7c8ed9 |
| 0x007C8ED0 | 8b442404 | mov | eax, dword ptr [esp + 4] |
| 0x007C8ED4 | f7e1 | mul | ecx |
| 0x007C8ED6 | c21000 | ret | 0x10 |
| 0x007C8ED9 | 53 | push | ebx |
| 0x007C8EDA | f7e1 | mul | ecx |
| 0x007C8EDC | 8bd8 | mov | ebx, eax |
| 0x007C8EDE | 8b442408 | mov | eax, dword ptr [esp + 8] |
| 0x007C8EE2 | f7642414 | mul | dword ptr [esp + 0x14] |
| 0x007C8EE6 | 03d8 | add | ebx, eax |
| 0x007C8EE8 | 8b442408 | mov | eax, dword ptr [esp + 8] |
| 0x007C8EEC | f7e1 | mul | ecx |
| 0x007C8EEE | 03d3 | add | edx, ebx |
| 0x007C8EF0 | 5b | pop | ebx |
| 0x007C8EF1 | c21000 | ret | 0x10 |
| 0x007C8EF4 | 55 | push | ebp |
| 0x007C8EF5 | 8bec | mov | ebp, esp |
| 0x007C8EF7 | 83ec20 | sub | esp, 0x20 |
| 0x007C8EFA | 8b4508 | mov | eax, dword ptr [ebp + 8] |
| 0x007C8EFD | 56 | push | esi |
| 0x007C8EFE | 8945e8 | mov | dword ptr [ebp - 0x18], eax |
| 0x007C8F01 | 8945e0 | mov | dword ptr [ebp - 0x20], eax |
| 0x007C8F04 | 8d4510 | lea | eax, [ebp + 0x10] |
| 0x007C8F07 | c745ec42000000 | mov | dword ptr [ebp - 0x14], 0x42 |
| 0x007C8F0E | 50 | push | eax |
| 0x007C8F0F | 8d45e0 | lea | eax, [ebp - 0x20] |
| 0x007C8F12 | ff750c | push | dword ptr [ebp + 0xc] |
| 0x007C8F15 | c745e4ffffff7f | mov | dword ptr [ebp - 0x1c], 0x7fffffff |
| 0x007C8F1C | 50 | push | eax |
| 0x007C8F1D | e883530000 | call | 0x7ce2a5 |
| 0x007C8F22 | 83c40c | add | esp, 0xc |
| 0x007C8F25 | ff4de4 | dec | dword ptr [ebp - 0x1c] |
| 0x007C8F28 | 8bf0 | mov | esi, eax |
| 0x007C8F2A | 7808 | js | 0x7c8f34 |
| 0x007C8F2C | 8b45e0 | mov | eax, dword ptr [ebp - 0x20] |
| 0x007C8F2F | 802000 | and | byte ptr [eax], 0 |
| 0x007C8F32 | eb0d | jmp | 0x7c8f41 |
| 0x007C8F34 | 8d45e0 | lea | eax, [ebp - 0x20] |
| 0x007C8F37 | 50 | push | eax |
| 0x007C8F38 | 6a00 | push | 0 |
| 0x007C8F3A | e84e520000 | call | 0x7ce18d |
| 0x007C8F3F | 59 | pop | ecx |
| 0x007C8F40 | 59 | pop | ecx |
| 0x007C8F41 | 8bc6 | mov | eax, esi |
| 0x007C8F43 | 5e | pop | esi |
| 0x007C8F44 | c9 | leave |  |
| 0x007C8F45 | c3 | ret |  |
| 0x007C8F46 | e813000000 | call | 0x7c8f5e |
| 0x007C8F4B | e8af5b0000 | call | 0x7ceaff |
| 0x007C8F50 | a3a081b700 | mov | dword ptr [0xb781a0], eax |
| 0x007C8F55 | e8555b0000 | call | 0x7ceaaf |
| 0x007C8F5A | dbe2 | fnclex |  |
| 0x007C8F5C | c3 | ret |  |
| 0x007C8F5D | c3 | ret |  |
| 0x007C8F5E | b8d8ee7c00 | mov | eax, 0x7ceed8 |
| 0x007C8F63 | c705d4c4870082eb7c00 | mov | dword ptr [0x87c4d4], 0x7ceb82 |
| 0x007C8F6D | a3d0c48700 | mov | dword ptr [0x87c4d0], eax |
| 0x007C8F72 | c705d8c48700e8eb7c00 | mov | dword ptr [0x87c4d8], 0x7cebe8 |
| 0x007C8F7C | c705dcc4870028eb7c00 | mov | dword ptr [0x87c4dc], 0x7ceb28 |
| 0x007C8F86 | c705e0c48700d0eb7c00 | mov | dword ptr [0x87c4e0], 0x7cebd0 |
| 0x007C8F90 | a3e4c48700 | mov | dword ptr [0x87c4e4], eax |
| 0x007C8F95 | c3 | ret |  |
| 0x007C8F96 | 8b4c2404 | mov | ecx, dword ptr [esp + 4] |
| 0x007C8F9A | a19c81b700 | mov | eax, dword ptr [0xb7819c] |
| 0x007C8F9F | 890d9c81b700 | mov | dword ptr [0xb7819c], ecx |
| 0x007C8FA5 | c3 | ret |  |
| 0x007C8FA6 | cc | int3 |  |
| 0x007C8FA7 | cc | int3 |  |
| 0x007C8FA8 | cc | int3 |  |
| 0x007C8FA9 | cc | int3 |  |
| 0x007C8FAA | cc | int3 |  |
| 0x007C8FAB | cc | int3 |  |
| 0x007C8FAC | cc | int3 |  |
| 0x007C8FAD | cc | int3 |  |
| 0x007C8FAE | cc | int3 |  |
| 0x007C8FAF | cc | int3 |  |
| 0x007C8FB0 | 83ec10 | sub | esp, 0x10 |
| 0x007C8FB3 | d9c9 | fxch | st(1) |
| 0x007C8FB5 | dd1c24 | fstp | qword ptr [esp] |
| 0x007C8FB8 | dd542408 | fst | qword ptr [esp + 8] |
| 0x007C8FBC | 8b44240c | mov | eax, dword ptr [esp + 0xc] |
| 0x007C8FC0 | e80d000000 | call | 0x7c8fd2 |
| 0x007C8FC5 | 83c410 | add | esp, 0x10 |
| 0x007C8FC8 | c3 | ret |  |
| 0x007C8FC9 | 8d54240c | lea | edx, [esp + 0xc] |
| 0x007C8FCD | e803640000 | call | 0x7cf3d5 |
| 0x007C8FD2 | 8bc8 | mov | ecx, eax |
| 0x007C8FD4 | 50 | push | eax |
| 0x007C8FD5 | 9b | wait |  |
| 0x007C8FD6 | d93c24 | fnstcw | word ptr [esp] |
| 0x007C8FD9 | 66813c247f02 | cmp | word ptr [esp], 0x27f |
| 0x007C8FDF | 7405 | je | 0x7c8fe6 |
| 0x007C8FE1 | e8bf630000 | call | 0x7cf3a5 |
| 0x007C8FE6 | 81e10000f07f | and | ecx, 0x7ff00000 |
| 0x007C8FEC | 8d542408 | lea | edx, [esp + 8] |
| 0x007C8FF0 | 81f90000f07f | cmp | ecx, 0x7ff00000 |
| 0x007C8FF6 | 0f849d000000 | je | 0x7c9099 |
| 0x007C8FFC | e8d4630000 | call | 0x7cf3d5 |
| 0x007C9001 | 0f848e000000 | je | 0x7c9095 |
| 0x007C9007 | a90000f07f | test | eax, 0x7ff00000 |
| 0x007C900C | 0f84f6000000 | je | 0x7c9108 |
| 0x007C9012 | 8a4c240f | mov | cl, byte ptr [esp + 0xf] |

- eax 写指令索引 = [8, 23, 26, 27, 28, 42, 44, 47, 50, 56, 63, 64, 66, 67, 85, 90, 96, 99, 107, 111, 114, 123, 126, 132, 143, 152, 169, 188]
- 首个 ret 索引 = 5 ; 全部 ret 索引 = [5, 55, 92, 103, 135, 141, 142, 150, 154, 172]
- ret 前最后 eax 写 = 无
- 参数引用 [esp+4]/[esp+8]/[ebp+8]/[ebp+0xC] 指令索引 = [1, 13, 16, 28, 31, 46, 48, 60, 61, 67, 85, 90, 96, 99, 107, 115, 151, 168, 183]
- 函数体内引用全局槽 0x89E410 的指令索引 = []

### 入口对齐核验（misalign evidence）
- entry+0x0: `push 1`
- entry+0x1: `add edi, edi`
- entry+0x2: `push dword ptr [esp + 8]`
- entry+0x3: `je 0x7c8e40`
- 说明：CALLEE 是 2832 个 E8 rel32 的调用目标，按 x86 调用约定为指令边界；entry+0 与 entry+1..3 解码不同，entry+0 为主会话采用的对齐。

### 关键：0x7C8E17 是 8 字节 thunk，真实分配器在 0x7C9442

- 入口 0x7C8E17 的 8 字节：`6a01 ff742408 e820060000 59 59 c3`
  - `push 1` ; `push dword ptr [esp+8]`（cdecl: 取调用者 arg1=8）；`call 0x7C9442`；`pop ecx; pop ecx; ret`
- 首个 ret @ 0x7C8E24（thunk 结束）；其后 0x7C8E25 是独立函数入口（`push ebp; mov ebp,esp`），属于 0x200 粗窗口的后续函数，非 0x7C8E17 本体。
- 因此 ret 前 eax 写为 0 是 thunk 的正常现象：eax 来自 0x7C9442 返回；0x7C9442 的返回值语义需单独取证。

### 0x7C9442 入口后 0x200 逐指令（detail）

| VA | hex | mnemonic | op_str |
|---|---|---|---|
| 0x007C9442 | 837c2404e0 | cmp | dword ptr [esp + 4], -0x20 |
| 0x007C9447 | 7722 | ja | 0x7c946b |
| 0x007C9449 | ff742404 | push | dword ptr [esp + 4] |
| 0x007C944D | e81c000000 | call | 0x7c946e |
| 0x007C9452 | 85c0 | test | eax, eax |
| 0x007C9454 | 59 | pop | ecx |
| 0x007C9455 | 7516 | jne | 0x7c946d |
| 0x007C9457 | 39442408 | cmp | dword ptr [esp + 8], eax |
| 0x007C945B | 7410 | je | 0x7c946d |
| 0x007C945D | ff742404 | push | dword ptr [esp + 4] |
| 0x007C9461 | e882720000 | call | 0x7d06e8 |
| 0x007C9466 | 85c0 | test | eax, eax |
| 0x007C9468 | 59 | pop | ecx |
| 0x007C9469 | 75de | jne | 0x7c9449 |
| 0x007C946B | 33c0 | xor | eax, eax |
| 0x007C946D | c3 | ret |  |
| 0x007C946E | 56 | push | esi |
| 0x007C946F | 8b742408 | mov | esi, dword ptr [esp + 8] |
| 0x007C9473 | 3b3584c58700 | cmp | esi, dword ptr [0x87c584] |
| 0x007C9479 | 57 | push | edi |
| 0x007C947A | 7721 | ja | 0x7c949d |
| 0x007C947C | 6a09 | push | 9 |
| 0x007C947E | e872450000 | call | 0x7cd9f5 |
| 0x007C9483 | 56 | push | esi |
| 0x007C9484 | e88a660000 | call | 0x7cfb13 |
| 0x007C9489 | 6a09 | push | 9 |
| 0x007C948B | 8bf8 | mov | edi, eax |
| 0x007C948D | e8c4450000 | call | 0x7cda56 |
| 0x007C9492 | 83c40c | add | esp, 0xc |
| 0x007C9495 | 85ff | test | edi, edi |
| 0x007C9497 | 7404 | je | 0x7c949d |
| 0x007C9499 | 8bc7 | mov | eax, edi |
| 0x007C949B | eb1c | jmp | 0x7c94b9 |
| 0x007C949D | 85f6 | test | esi, esi |
| 0x007C949F | 7503 | jne | 0x7c94a4 |
| 0x007C94A1 | 6a01 | push | 1 |
| 0x007C94A3 | 5e | pop | esi |
| 0x007C94A4 | 83c60f | add | esi, 0xf |
| 0x007C94A7 | 83e6f0 | and | esi, 0xfffffff0 |
| 0x007C94AA | 56 | push | esi |
| 0x007C94AB | 6a00 | push | 0 |
| 0x007C94AD | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x007C94B3 | ff1578127e00 | call | dword ptr [0x7e1278] |
| 0x007C94B9 | 5f | pop | edi |
| 0x007C94BA | 5e | pop | esi |
| 0x007C94BB | c3 | ret |  |
| 0x007C94BC | 55 | push | ebp |
| 0x007C94BD | 8bec | mov | ebp, esp |
| 0x007C94BF | 56 | push | esi |
| 0x007C94C0 | ff7514 | push | dword ptr [ebp + 0x14] |
| 0x007C94C3 | e8311f0000 | call | 0x7cb3f9 |
| 0x007C94C8 | ff7514 | push | dword ptr [ebp + 0x14] |
| 0x007C94CB | ff7510 | push | dword ptr [ebp + 0x10] |
| 0x007C94CE | ff750c | push | dword ptr [ebp + 0xc] |
| 0x007C94D1 | ff7508 | push | dword ptr [ebp + 8] |
| 0x007C94D4 | e812000000 | call | 0x7c94eb |
| 0x007C94D9 | ff7514 | push | dword ptr [ebp + 0x14] |
| 0x007C94DC | 8bf0 | mov | esi, eax |
| 0x007C94DE | e8681f0000 | call | 0x7cb44b |
| 0x007C94E3 | 83c418 | add | esp, 0x18 |
| 0x007C94E6 | 8bc6 | mov | eax, esi |
| 0x007C94E8 | 5e | pop | esi |
| 0x007C94E9 | 5d | pop | ebp |
| 0x007C94EA | c3 | ret |  |
| 0x007C94EB | 55 | push | ebp |
| 0x007C94EC | 8bec | mov | ebp, esp |
| 0x007C94EE | 51 | push | ecx |
| 0x007C94EF | 53 | push | ebx |
| 0x007C94F0 | 56 | push | esi |
| 0x007C94F1 | 57 | push | edi |
| 0x007C94F2 | 8b7d0c | mov | edi, dword ptr [ebp + 0xc] |
| 0x007C94F5 | 0faf7d10 | imul | edi, dword ptr [ebp + 0x10] |
| 0x007C94F9 | 8b5d08 | mov | ebx, dword ptr [ebp + 8] |
| 0x007C94FC | 8bcf | mov | ecx, edi |
| 0x007C94FE | 85ff | test | edi, edi |
| 0x007C9500 | 897dfc | mov | dword ptr [ebp - 4], edi |
| 0x007C9503 | 894d08 | mov | dword ptr [ebp + 8], ecx |
| 0x007C9506 | 7507 | jne | 0x7c950f |
| 0x007C9508 | 33c0 | xor | eax, eax |
| 0x007C950A | e9a9000000 | jmp | 0x7c95b8 |
| 0x007C950F | 8b7514 | mov | esi, dword ptr [ebp + 0x14] |
| 0x007C9512 | 66f7460c0c01 | test | word ptr [esi + 0xc], 0x10c |
| 0x007C9518 | 7408 | je | 0x7c9522 |
| 0x007C951A | 8b4618 | mov | eax, dword ptr [esi + 0x18] |
| 0x007C951D | 894514 | mov | dword ptr [ebp + 0x14], eax |
| 0x007C9520 | eb0c | jmp | 0x7c952e |
| 0x007C9522 | c7451400100000 | mov | dword ptr [ebp + 0x14], 0x1000 |
| 0x007C9529 | eb03 | jmp | 0x7c952e |
| 0x007C952B | 8b4d08 | mov | ecx, dword ptr [ebp + 8] |
| 0x007C952E | 66f7460c0c01 | test | word ptr [esi + 0xc], 0x10c |
| 0x007C9534 | 742a | je | 0x7c9560 |
| 0x007C9536 | 8b4604 | mov | eax, dword ptr [esi + 4] |
| 0x007C9539 | 85c0 | test | eax, eax |
| 0x007C953B | 7423 | je | 0x7c9560 |
| 0x007C953D | 3bc8 | cmp | ecx, eax |
| 0x007C953F | 8bf9 | mov | edi, ecx |
| 0x007C9541 | 7202 | jb | 0x7c9545 |
| 0x007C9543 | 8bf8 | mov | edi, eax |
| 0x007C9545 | 57 | push | edi |
| 0x007C9546 | ff36 | push | dword ptr [esi] |
| 0x007C9548 | 53 | push | ebx |
| 0x007C9549 | e8d2740000 | call | 0x7d0a20 |
| 0x007C954E | 297d08 | sub | dword ptr [ebp + 8], edi |
| 0x007C9551 | 297e04 | sub | dword ptr [esi + 4], edi |
| 0x007C9554 | 013e | add | dword ptr [esi], edi |
| 0x007C9556 | 83c40c | add | esp, 0xc |
| 0x007C9559 | 03df | add | ebx, edi |
| 0x007C955B | 8b7dfc | mov | edi, dword ptr [ebp - 4] |
| 0x007C955E | eb4b | jmp | 0x7c95ab |
| 0x007C9560 | 3b4d14 | cmp | ecx, dword ptr [ebp + 0x14] |
| 0x007C9563 | 722e | jb | 0x7c9593 |
| 0x007C9565 | 837d1400 | cmp | dword ptr [ebp + 0x14], 0 |
| 0x007C9569 | 8bc1 | mov | eax, ecx |
| 0x007C956B | 7409 | je | 0x7c9576 |
| 0x007C956D | 33d2 | xor | edx, edx |
| 0x007C956F | f77514 | div | dword ptr [ebp + 0x14] |
| 0x007C9572 | 8bc1 | mov | eax, ecx |
| 0x007C9574 | 2bc2 | sub | eax, edx |
| 0x007C9576 | 50 | push | eax |
| 0x007C9577 | 53 | push | ebx |
| 0x007C9578 | ff7610 | push | dword ptr [esi + 0x10] |
| 0x007C957B | e85f720000 | call | 0x7d07df |
| 0x007C9580 | 83c40c | add | esp, 0xc |
| 0x007C9583 | 85c0 | test | eax, eax |
| 0x007C9585 | 7436 | je | 0x7c95bd |
| 0x007C9587 | 83f8ff | cmp | eax, -1 |
| 0x007C958A | 7437 | je | 0x7c95c3 |
| 0x007C958C | 294508 | sub | dword ptr [ebp + 8], eax |
| 0x007C958F | 03d8 | add | ebx, eax |
| 0x007C9591 | eb18 | jmp | 0x7c95ab |
| 0x007C9593 | 56 | push | esi |
| 0x007C9594 | e86a710000 | call | 0x7d0703 |
| 0x007C9599 | 83f8ff | cmp | eax, -1 |
| 0x007C959C | 59 | pop | ecx |
| 0x007C959D | 7428 | je | 0x7c95c7 |
| 0x007C959F | 8803 | mov | byte ptr [ebx], al |
| 0x007C95A1 | 8b4618 | mov | eax, dword ptr [esi + 0x18] |
| 0x007C95A4 | 43 | inc | ebx |
| 0x007C95A5 | ff4d08 | dec | dword ptr [ebp + 8] |
| 0x007C95A8 | 894514 | mov | dword ptr [ebp + 0x14], eax |
| 0x007C95AB | 837d0800 | cmp | dword ptr [ebp + 8], 0 |
| 0x007C95AF | 0f8576ffffff | jne | 0x7c952b |
| 0x007C95B5 | 8b4510 | mov | eax, dword ptr [ebp + 0x10] |
| 0x007C95B8 | 5f | pop | edi |
| 0x007C95B9 | 5e | pop | esi |
| 0x007C95BA | 5b | pop | ebx |
| 0x007C95BB | c9 | leave |  |
| 0x007C95BC | c3 | ret |  |
| 0x007C95BD | 834e0c10 | or | dword ptr [esi + 0xc], 0x10 |
| 0x007C95C1 | eb04 | jmp | 0x7c95c7 |
| 0x007C95C3 | 834e0c20 | or | dword ptr [esi + 0xc], 0x20 |
| 0x007C95C7 | 8bc7 | mov | eax, edi |
| 0x007C95C9 | 33d2 | xor | edx, edx |
| 0x007C95CB | 2b4508 | sub | eax, dword ptr [ebp + 8] |
| 0x007C95CE | f7750c | div | dword ptr [ebp + 0xc] |
| 0x007C95D1 | ebe5 | jmp | 0x7c95b8 |
| 0x007C95D3 | 55 | push | ebp |
| 0x007C95D4 | 8bec | mov | ebp, esp |
| 0x007C95D6 | 56 | push | esi |
| 0x007C95D7 | ff7514 | push | dword ptr [ebp + 0x14] |
| 0x007C95DA | e81a1e0000 | call | 0x7cb3f9 |
| 0x007C95DF | ff7514 | push | dword ptr [ebp + 0x14] |
| 0x007C95E2 | ff7510 | push | dword ptr [ebp + 0x10] |
| 0x007C95E5 | ff750c | push | dword ptr [ebp + 0xc] |
| 0x007C95E8 | ff7508 | push | dword ptr [ebp + 8] |
| 0x007C95EB | e812000000 | call | 0x7c9602 |
| 0x007C95F0 | ff7514 | push | dword ptr [ebp + 0x14] |
| 0x007C95F3 | 8bf0 | mov | esi, eax |
| 0x007C95F5 | e8511e0000 | call | 0x7cb44b |
| 0x007C95FA | 83c418 | add | esp, 0x18 |
| 0x007C95FD | 8bc6 | mov | eax, esi |
| 0x007C95FF | 5e | pop | esi |
| 0x007C9600 | 5d | pop | ebp |
| 0x007C9601 | c3 | ret |  |
| 0x007C9602 | 55 | push | ebp |
| 0x007C9603 | 8bec | mov | ebp, esp |
| 0x007C9605 | 51 | push | ecx |
| 0x007C9606 | 53 | push | ebx |
| 0x007C9607 | 56 | push | esi |
| 0x007C9608 | 57 | push | edi |
| 0x007C9609 | 8b7d0c | mov | edi, dword ptr [ebp + 0xc] |
| 0x007C960C | 0faf7d10 | imul | edi, dword ptr [ebp + 0x10] |
| 0x007C9610 | 8b4508 | mov | eax, dword ptr [ebp + 8] |
| 0x007C9613 | 897dfc | mov | dword ptr [ebp - 4], edi |
| 0x007C9616 | 85ff | test | edi, edi |
| 0x007C9618 | 894508 | mov | dword ptr [ebp + 8], eax |
| 0x007C961B | 8bdf | mov | ebx, edi |
| 0x007C961D | 7507 | jne | 0x7c9626 |
| 0x007C961F | 33c0 | xor | eax, eax |
| 0x007C9621 | e9cd000000 | jmp | 0x7c96f3 |
| 0x007C9626 | 8b7514 | mov | esi, dword ptr [ebp + 0x14] |
| 0x007C9629 | 66f7460c0c01 | test | word ptr [esi + 0xc], 0x10c |
| 0x007C962F | 7408 | je | 0x7c9639 |
| 0x007C9631 | 8b4618 | mov | eax, dword ptr [esi + 0x18] |
| 0x007C9634 | 894514 | mov | dword ptr [ebp + 0x14], eax |
| 0x007C9637 | eb07 | jmp | 0x7c9640 |
| 0x007C9639 | c7451400100000 | mov | dword ptr [ebp + 0x14], 0x1000 |

- 0x7C9442 eax 写索引 = [14, 31, 60, 78, 83, 91, 112, 116, 117, 136, 142, 151, 153, 170, 182, 188, 193]
- 0x7C9442 首个 ret 索引 = 15 ; 全部 ret = [15, 45, 63, 147, 173]
- 0x7C9442 ret 前最后 eax 写 = 0x007C946B `xor eax, eax`
- 0x7C9442 调用/操作数中命中分配关键词 = 无
- 0x7C9442 窗口内 ret 点前 12 条指令：
  - `0x007C944D | e81c000000 | call | 0x7c946e`
  - `0x007C9452 | 85c0 | test | eax, eax`
  - `0x007C9454 | 59 | pop | ecx`
  - `0x007C9455 | 7516 | jne | 0x7c946d`
  - `0x007C9457 | 39442408 | cmp | dword ptr [esp + 8], eax`
  - `0x007C945B | 7410 | je | 0x7c946d`
  - `0x007C945D | ff742404 | push | dword ptr [esp + 4]`
  - `0x007C9461 | e882720000 | call | 0x7d06e8`
  - `0x007C9466 | 85c0 | test | eax, eax`
  - `0x007C9468 | 59 | pop | ecx`
  - `0x007C9469 | 75de | jne | 0x7c9449`
  - `0x007C946B | 33c0 | xor | eax, eax`
  - `0x007C946D | c3 | ret | `

## 4. 2832 E8 rel32 调用点统计

- .text VA=0x00401000 raw=[0x1000,0x3E1000)
- 严格 E8 rel32 口径命中 `0x7C8E17` 的调用点数 = 2832
- call 前最近 6 条含 `push 8` 的调用点数 = 176 (占比 0.0621)
- 其中返回值紧接 `mov esi,eax` 或 `mov [reg+disp],eax` 的计数 = 6
- 全部调用点 call 后首条指令对 eax 处理分类 = {'mov_eax_src': 368, 'other': 2243, 'mov_esi_eax': 221}
- 前 20 个含 push8 的调用点 VA：0x0044866B, 0x0047AC71, 0x0047ACCF, 0x0047AD56, 0x004869CF, 0x00488315, 0x004894AB, 0x0048975D, 0x0048EC00, 0x0048EC26, 0x0048EC77, 0x0048ED22, 0x0048ED79, 0x0048EE30, 0x0048EE87, 0x0048EF3E, 0x0048EF95, 0x0048F07A, 0x0048F0CB, 0x0048F17E
- 前 20 个 push8 且返回 eax->esi/内存 的调用点 VA：0x0047AC71, 0x0047ACCF, 0x0047AD56, 0x00525B50, 0x00525ECA, 0x00769223
- E8 正控 0x7C8E17 计数 = 2832 ; E8 反控虚构目标 0xDEADBEEF 计数 = 0

## 5. 全局槽写入前后 chain / 链表判定

### 站点 0x0047AAEE (12B `c70510e4890000000000b91c`, align adj=0)
  - `0x0047AABE | 90 | nop | `
  - `0x0047AABF | 90 | nop | `
  - `0x0047AAC0 | 56 | push | esi`
  - `0x0047AAC1 | 8b3510e48900 | mov | esi, dword ptr [0x89e410]`
  - `0x0047AAC7 | 85f6 | test | esi, esi`
  - `0x0047AAC9 | 7423 | je | 0x47aaee`
  - `0x0047AACB | 57 | push | edi`
  - `0x0047AACC | 8b4604 | mov | eax, dword ptr [esi + 4]`
  - `0x0047AACF | 8b3e | mov | edi, dword ptr [esi]`
  - `0x0047AAD1 | 85c0 | test | eax, eax`
  - `0x0047AAD3 | 7409 | je | 0x47aade`
  - `0x0047AAD5 | 50 | push | eax`
  - `0x0047AAD6 | e80de93400 | call | 0x7c93e8`
  - `0x0047AADB | 83c404 | add | esp, 4`
  - `0x0047AADE | 56 | push | esi`
  - `0x0047AADF | e859e03400 | call | 0x7c8b3d`
  - `0x0047AAE4 | 83c404 | add | esp, 4`
  - `0x0047AAE7 | 8bf7 | mov | esi, edi`
  - `0x0047AAE9 | 85ff | test | edi, edi`
  - `0x0047AAEB | 75df | jne | 0x47aacc`
  - `0x0047AAED | 5f | pop | edi`
  - `0x0047AAEE | c70510e4890000000000 | mov | dword ptr [0x89e410], 0`
  - `0x0047AAF8 | b91ce48900 | mov | ecx, 0x89e41c`
  - `0x0047AAFD | 5e | pop | esi`
  - `0x0047AAFE | e90d000000 | jmp | 0x47ab10`
  - `0x0047AB03 | 90 | nop | `
  - `0x0047AB04 | 90 | nop | `
  - `0x0047AB05 | 90 | nop | `
  - `0x0047AB06 | 90 | nop | `

### 站点 0x0047AC98 (12B `893510e48900eb6e8b0185c0`, align adj=0)
  - `0x0047AC68 | 6a08 | push | 8`
  - `0x0047AC6A | 80c141 | add | cl, 0x41`
  - `0x0047AC6D | 884c2418 | mov | byte ptr [esp + 0x18], cl`
  - `0x0047AC71 | e8a1e13400 | call | 0x7c8e17`
  - `0x0047AC76 | 8d542418 | lea | edx, [esp + 0x18]`
  - `0x0047AC7A | 8bf0 | mov | esi, eax`
  - `0x0047AC7C | 52 | push | edx`
  - `0x0047AC7D | e886a73500 | call | 0x7d5408`
  - `0x0047AC82 | 894604 | mov | dword ptr [esi + 4], eax`
  - `0x0047AC85 | c70600000000 | mov | dword ptr [esi], 0`
  - `0x0047AC8B | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410]`
  - `0x0047AC91 | 83c408 | add | esp, 8`
  - `0x0047AC94 | 85c9 | test | ecx, ecx`
  - `0x0047AC96 | 7508 | jne | 0x47aca0`
  - `0x0047AC98 | 893510e48900 | mov | dword ptr [0x89e410], esi`
  - `0x0047AC9E | eb6e | jmp | 0x47ad0e`
  - `0x0047ACA0 | 8b01 | mov | eax, dword ptr [ecx]`
  - `0x0047ACA2 | 85c0 | test | eax, eax`
  - `0x0047ACA4 | 7466 | je | 0x47ad0c`
  - `0x0047ACA6 | 8bc8 | mov | ecx, eax`
  - `0x0047ACA8 | 8b01 | mov | eax, dword ptr [ecx]`
  - `0x0047ACAA | 85c0 | test | eax, eax`

### 站点 0x0047ACF6 (12B `893510e48900eb108b0185c0`, align adj=0)
  - `0x0047ACC6 | 83f802 | cmp | eax, 2`
  - `0x0047ACC9 | 7543 | jne | 0x47ad0e`
  - `0x0047ACCB | 6a08 | push | 8`
  - `0x0047ACCD | b301 | mov | bl, 1`
  - `0x0047ACCF | e843e13400 | call | 0x7c8e17`
  - `0x0047ACD4 | 8bf0 | mov | esi, eax`
  - `0x0047ACD6 | 8d442418 | lea | eax, [esp + 0x18]`
  - `0x0047ACDA | 50 | push | eax`
  - `0x0047ACDB | e828a73500 | call | 0x7d5408`
  - `0x0047ACE0 | 894604 | mov | dword ptr [esi + 4], eax`
  - `0x0047ACE3 | c70600000000 | mov | dword ptr [esi], 0`
  - `0x0047ACE9 | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410]`
  - `0x0047ACEF | 83c408 | add | esp, 8`
  - `0x0047ACF2 | 85c9 | test | ecx, ecx`
  - `0x0047ACF4 | 7508 | jne | 0x47acfe`
  - `0x0047ACF6 | 893510e48900 | mov | dword ptr [0x89e410], esi`
  - `0x0047ACFC | eb10 | jmp | 0x47ad0e`
  - `0x0047ACFE | 8b01 | mov | eax, dword ptr [ecx]`
  - `0x0047AD00 | 85c0 | test | eax, eax`
  - `0x0047AD02 | 7408 | je | 0x47ad0c`
  - `0x0047AD04 | 8bc8 | mov | ecx, eax`
  - `0x0047AD06 | 8b01 | mov | eax, dword ptr [ecx]`
  - `0x0047AD08 | 85c0 | test | eax, eax`

### 站点 0x0047AD79 (12B `893510e489005f5ec38b0185`, align adj=0)
  - `0x0047AD49 | 90 | nop | `
  - `0x0047AD4A | 90 | nop | `
  - `0x0047AD4B | 90 | nop | `
  - `0x0047AD4C | 90 | nop | `
  - `0x0047AD4D | 90 | nop | `
  - `0x0047AD4E | 90 | nop | `
  - `0x0047AD4F | 90 | nop | `
  - `0x0047AD50 | 56 | push | esi`
  - `0x0047AD51 | 57 | push | edi`
  - `0x0047AD52 | 8bf9 | mov | edi, ecx`
  - `0x0047AD54 | 6a08 | push | 8`
  - `0x0047AD56 | e8bce03400 | call | 0x7c8e17`
  - `0x0047AD5B | 57 | push | edi`
  - `0x0047AD5C | 8bf0 | mov | esi, eax`
  - `0x0047AD5E | e8a5a63500 | call | 0x7d5408`
  - `0x0047AD63 | 894604 | mov | dword ptr [esi + 4], eax`
  - `0x0047AD66 | c70600000000 | mov | dword ptr [esi], 0`
  - `0x0047AD6C | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410]`
  - `0x0047AD72 | 83c408 | add | esp, 8`
  - `0x0047AD75 | 85c9 | test | ecx, ecx`
  - `0x0047AD77 | 7509 | jne | 0x47ad82`
  - `0x0047AD79 | 893510e48900 | mov | dword ptr [0x89e410], esi`
  - `0x0047AD7F | 5f | pop | edi`
  - `0x0047AD80 | 5e | pop | esi`
  - `0x0047AD81 | c3 | ret | `
  - `0x0047AD82 | 8b01 | mov | eax, dword ptr [ecx]`
  - `0x0047AD84 | 85c0 | test | eax, eax`
  - `0x0047AD86 | 7408 | je | 0x47ad90`
  - `0x0047AD88 | 8bc8 | mov | ecx, eax`

### 站点 0x0047ADED (12B `893d10e489005f5ec3c70510`, align adj=0)
  - `0x0047ADBD | 90 | nop | `
  - `0x0047ADBE | 90 | nop | `
  - `0x0047ADBF | 90 | nop | `
  - `0x0047ADC0 | 56 | push | esi`
  - `0x0047ADC1 | 8b3510e48900 | mov | esi, dword ptr [0x89e410]`
  - `0x0047ADC7 | 85f6 | test | esi, esi`
  - `0x0047ADC9 | 742b | je | 0x47adf6`
  - `0x0047ADCB | 57 | push | edi`
  - `0x0047ADCC | 8b4604 | mov | eax, dword ptr [esi + 4]`
  - `0x0047ADCF | 8b3e | mov | edi, dword ptr [esi]`
  - `0x0047ADD1 | 85c0 | test | eax, eax`
  - `0x0047ADD3 | 7409 | je | 0x47adde`
  - `0x0047ADD5 | 50 | push | eax`
  - `0x0047ADD6 | e80de63400 | call | 0x7c93e8`
  - `0x0047ADDB | 83c404 | add | esp, 4`
  - `0x0047ADDE | 56 | push | esi`
  - `0x0047ADDF | e859dd3400 | call | 0x7c8b3d`
  - `0x0047ADE4 | 83c404 | add | esp, 4`
  - `0x0047ADE7 | 8bf7 | mov | esi, edi`
  - `0x0047ADE9 | 85ff | test | edi, edi`
  - `0x0047ADEB | 75df | jne | 0x47adcc`
  - `0x0047ADED | 893d10e48900 | mov | dword ptr [0x89e410], edi`
  - `0x0047ADF3 | 5f | pop | edi`
  - `0x0047ADF4 | 5e | pop | esi`
  - `0x0047ADF5 | c3 | ret | `
  - `0x0047ADF6 | c70510e4890000000000 | mov | dword ptr [0x89e410], 0`
  - `0x0047AE00 | 5e | pop | esi`
  - `0x0047AE01 | c3 | ret | `
  - `0x0047AE02 | 90 | nop | `

### 站点 0x0047ADF6 (12B `c70510e48900000000005ec3`, align adj=0)
  - `0x0047ADC6 | 0085f6742b57 | add | byte ptr [ebp + 0x572b74f6], al`
  - `0x0047ADCC | 8b4604 | mov | eax, dword ptr [esi + 4]`
  - `0x0047ADCF | 8b3e | mov | edi, dword ptr [esi]`
  - `0x0047ADD1 | 85c0 | test | eax, eax`
  - `0x0047ADD3 | 7409 | je | 0x47adde`
  - `0x0047ADD5 | 50 | push | eax`
  - `0x0047ADD6 | e80de63400 | call | 0x7c93e8`
  - `0x0047ADDB | 83c404 | add | esp, 4`
  - `0x0047ADDE | 56 | push | esi`
  - `0x0047ADDF | e859dd3400 | call | 0x7c8b3d`
  - `0x0047ADE4 | 83c404 | add | esp, 4`
  - `0x0047ADE7 | 8bf7 | mov | esi, edi`
  - `0x0047ADE9 | 85ff | test | edi, edi`
  - `0x0047ADEB | 75df | jne | 0x47adcc`
  - `0x0047ADED | 893d10e48900 | mov | dword ptr [0x89e410], edi`
  - `0x0047ADF3 | 5f | pop | edi`
  - `0x0047ADF4 | 5e | pop | esi`
  - `0x0047ADF5 | c3 | ret | `
  - `0x0047ADF6 | c70510e4890000000000 | mov | dword ptr [0x89e410], 0`
  - `0x0047AE00 | 5e | pop | esi`
  - `0x0047AE01 | c3 | ret | `
  - `0x0047AE02 | 90 | nop | `
  - `0x0047AE03 | 90 | nop | `
  - `0x0047AE04 | 90 | nop | `
  - `0x0047AE05 | 90 | nop | `
  - `0x0047AE06 | 90 | nop | `

### 0x47AD79 与 0x47ADED 关键节点抽取

- 站点 0x0047AD79 邻域（detail）：
  - `0x0047AD29 | bbe6340083 | mov | ebx, 0x830034e6 | `
  - `0x0047AD2E | c40433 | les | eax, ptr [ebx + esi] | eax`
  - `0x0047AD31 | c084db5f5e5d5b0f | rol | byte ptr [ebx + ebx*8 + 0x5b5d5e5f], 0xf | `
  - `0x0047AD39 | 94 | xchg | esp, eax | eax`
  - `0x0047AD3A | c081c408010000 | rol | byte ptr [ecx + 0x108c4], 0 | `
  - `0x0047AD41 | c3 | ret |  | `
  - `0x0047AD42 | 90 | nop |  | `
  - `0x0047AD43 | 90 | nop |  | `
  - `0x0047AD44 | 90 | nop |  | `
  - `0x0047AD45 | 90 | nop |  | `
  - `0x0047AD46 | 90 | nop |  | `
  - `0x0047AD47 | 90 | nop |  | `
  - `0x0047AD48 | 90 | nop |  | `
  - `0x0047AD49 | 90 | nop |  | `
  - `0x0047AD4A | 90 | nop |  | `
  - `0x0047AD4B | 90 | nop |  | `
  - `0x0047AD4C | 90 | nop |  | `
  - `0x0047AD4D | 90 | nop |  | `
  - `0x0047AD4E | 90 | nop |  | `
  - `0x0047AD4F | 90 | nop |  | `
  - `0x0047AD50 | 56 | push | esi | esi`
  - `0x0047AD51 | 57 | push | edi | edi`
  - `0x0047AD52 | 8bf9 | mov | edi, ecx | edi`
  - `0x0047AD54 | 6a08 | push | 8 | `
  - `0x0047AD56 | e8bce03400 | call | 0x7c8e17 | `
  - `0x0047AD5B | 57 | push | edi | edi`
  - `0x0047AD5C | 8bf0 | mov | esi, eax | eax,esi`
  - `0x0047AD5E | e8a5a63500 | call | 0x7d5408 | `
  - `0x0047AD63 | 894604 | mov | dword ptr [esi + 4], eax | eax`
  - `0x0047AD66 | c70600000000 | mov | dword ptr [esi], 0 | `
  - `0x0047AD6C | 8b0d10e48900 | mov | ecx, dword ptr [0x89e410] | GLOBAL_SLOT`
  - `0x0047AD72 | 83c408 | add | esp, 8 | `
  - `0x0047AD75 | 85c9 | test | ecx, ecx | `
  - `0x0047AD77 | 7509 | jne | 0x47ad82 | `
  - `0x0047AD79 | 893510e48900 | mov | dword ptr [0x89e410], esi | GLOBAL_SLOT,esi`
  - `0x0047AD7F | 5f | pop | edi | edi`
  - `0x0047AD80 | 5e | pop | esi | esi`
  - `0x0047AD81 | c3 | ret |  | `
  - `0x0047AD82 | 8b01 | mov | eax, dword ptr [ecx] | eax`
  - `0x0047AD84 | 85c0 | test | eax, eax | eax`
  - `0x0047AD86 | 7408 | je | 0x47ad90 | `
  - `0x0047AD88 | 8bc8 | mov | ecx, eax | eax`
  - `0x0047AD8A | 8b01 | mov | eax, dword ptr [ecx] | eax`
  - `0x0047AD8C | 85c0 | test | eax, eax | eax`

- 站点 0x0047ADED 邻域（detail）：
  - `0x0047AD9D | 90 | nop |  | `
  - `0x0047AD9E | 90 | nop |  | `
  - `0x0047AD9F | 90 | nop |  | `
  - `0x0047ADA0 | a114e48900 | mov | eax, dword ptr [0x89e414] | eax`
  - `0x0047ADA5 | 890d14e48900 | mov | dword ptr [0x89e414], ecx | `
  - `0x0047ADAB | a318e48900 | mov | dword ptr [0x89e418], eax | eax`
  - `0x0047ADB0 | c3 | ret |  | `
  - `0x0047ADB1 | 90 | nop |  | `
  - `0x0047ADB2 | 90 | nop |  | `
  - `0x0047ADB3 | 90 | nop |  | `
  - `0x0047ADB4 | 90 | nop |  | `
  - `0x0047ADB5 | 90 | nop |  | `
  - `0x0047ADB6 | 90 | nop |  | `
  - `0x0047ADB7 | 90 | nop |  | `
  - `0x0047ADB8 | 90 | nop |  | `
  - `0x0047ADB9 | 90 | nop |  | `
  - `0x0047ADBA | 90 | nop |  | `
  - `0x0047ADBB | 90 | nop |  | `
  - `0x0047ADBC | 90 | nop |  | `
  - `0x0047ADBD | 90 | nop |  | `
  - `0x0047ADBE | 90 | nop |  | `
  - `0x0047ADBF | 90 | nop |  | `
  - `0x0047ADC0 | 56 | push | esi | esi`
  - `0x0047ADC1 | 8b3510e48900 | mov | esi, dword ptr [0x89e410] | GLOBAL_SLOT,esi`
  - `0x0047ADC7 | 85f6 | test | esi, esi | esi`
  - `0x0047ADC9 | 742b | je | 0x47adf6 | `
  - `0x0047ADCB | 57 | push | edi | edi`
  - `0x0047ADCC | 8b4604 | mov | eax, dword ptr [esi + 4] | eax`
  - `0x0047ADCF | 8b3e | mov | edi, dword ptr [esi] | edi`
  - `0x0047ADD1 | 85c0 | test | eax, eax | eax`
  - `0x0047ADD3 | 7409 | je | 0x47adde | `
  - `0x0047ADD5 | 50 | push | eax | eax`
  - `0x0047ADD6 | e80de63400 | call | 0x7c93e8 | `
  - `0x0047ADDB | 83c404 | add | esp, 4 | `
  - `0x0047ADDE | 56 | push | esi | esi`
  - `0x0047ADDF | e859dd3400 | call | 0x7c8b3d | `
  - `0x0047ADE4 | 83c404 | add | esp, 4 | `
  - `0x0047ADE7 | 8bf7 | mov | esi, edi | esi,edi`
  - `0x0047ADE9 | 85ff | test | edi, edi | edi`
  - `0x0047ADEB | 75df | jne | 0x47adcc | `
  - `0x0047ADED | 893d10e48900 | mov | dword ptr [0x89e410], edi | GLOBAL_SLOT,edi`
  - `0x0047ADF3 | 5f | pop | edi | edi`
  - `0x0047ADF4 | 5e | pop | esi | esi`
  - `0x0047ADF5 | c3 | ret |  | `
  - `0x0047ADF6 | c70510e4890000000000 | mov | dword ptr [0x89e410], 0 | GLOBAL_SLOT`
  - `0x0047AE00 | 5e | pop | esi | esi`
  - `0x0047AE01 | c3 | ret |  | `
  - `0x0047AE02 | 90 | nop |  | `
  - `0x0047AE03 | 90 | nop |  | `
  - `0x0047AE04 | 90 | nop |  | `

## 6. H1/H2/H3 结论表与仍缺证据

| 假设 | 关键判据 | 实测观察 | 支持度 |
|---|---|---|---|
| H1 对象分配器返回 | thunk 目标含明确分配/初始化模式；多调用点 eax->esi->全局槽；固定 push 8 | 0x7C9442 分配调用=True, 对齐=True, 导入堆调用=True; push8站点=176, 返回->esi/内存=6, 全局槽写=0 | 强 |
| H2 通用 helper | 真实目标无明确分配模式，链仅数据等价 | 分配证据=有 | 不支持 |
| H3 不能定型 | 入口 misalign / 无 ret / 无真实目标 | 0x7C8E17 ret=5; 0x7C9442 ret=15; thunk已解析 | 不成立 |

- 综合判定：H1 强支持（0x7C8E17 是 push-1 thunk，真实目标 0x7C9442 含按-size 分配/对齐/导入堆调用；三写站点 push 8 -> call -> eax->esi -> [0x89E410]；0x47ADED 为同一全局槽链表弹出）

### 链表头/尾改写判定（0x47ADED vs 0x47AD79）

- 0x47AD79 写入 `[0x89E410] = esi`，esi 来自 call 0x7C8E17 返回（新对象指针；push 8 固定参数）。
- 0x47ADED 路径为 `edi = [esi]`（esi 指向节点，取下一节点）后 `[0x89E410] = edi`（全局槽写回下一节点）。
- 二者作用于同一全局槽 0x89E410，方向相反（一个写新对象、一个写 esi 解引用值），静态上构成同一全局槽的头指针改写模式（push/head<-new 与 pop/head<-next）。
- 限制：此为数据流/链表结构等价判定；禁止升格为函数指针或符号/类名，运行期行为未取证。

### 仍缺证据

- 0x7C9442 内 0x7CFB13 / 0x7CD9F5 / 0x7CDA56 及导入 0x7E1278 的符号/API 名（静态仅见调用点，未臆造符号名）。
- 0x89E410 的初始化点、是否被多链表共用、以及 [esi] 偏移（next/prev）语义需结合更多静态交叉引用确认。
- push8 统计基于 E8 rel32 字节扫描 + 最近 6 条对齐反汇编（adjust=0 全窗口连续解码），边界样本已给 VA 供复核。
- 不做运行期验证（禁启 gamemd.exe）；分配语义为静态结构推断（分配调用+对齐+导入堆调用），非运行期证实。

## 7. 正/反控汇总

- 写正控 0x47AC98: `893510e48900` -> `mov dword ptr [0x89e410], esi` = mov [0x89E410],esi
- 写反控 0x47AC99: `3510e48900eb` -> `xor eax, 0x89e410` （非同一写）
- E8 正控 0x7C8E17: 2832 ; E8 反控 0xDEADBEEF: 0
