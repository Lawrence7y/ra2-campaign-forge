# S452-R452-B · EVIDENCE

生成时间(UTC): 2026-12-06T13:03:12Z
取证方式: 单条 python3 脚本一次完成 PE 解析 / 全 .text 4字节小端字面查找 / 命中邻域逐起点 detail 解码 / 绝对地址操作数锚定 / 分类统计 / 函数边界 / .data 表 / 正反控 / 裁定。全程静态，未启动 gamemd.exe。

## 方法说明（v1–v3 失败记录，供复算）

- v1 取最高地址解码 → 命中被译成单字节 `cwde`/`xchg`，全部 LITERAL_ONLY，伪阴性。
- v2 按“含 disp 匹配 + 覆盖完整 + 更长指令优先”评分 → 把前一指令尾字节当起点，产出 `add byte ptr [ecx+0xb78b94],ah` 等 BASED 伪 WRITE。
- v3 用 disasm_lite 从 .text 起点线性扫描建边界 → 29 个命中 0 个对齐（节内嵌数据导致整体失步），全数 NO_DECODE_SYNC。
- v4（本报告）: 对每个字面命中，向前 16 字节逐起点开 detail 解码，**只接受 base==0 且 index==0 的绝对内存操作数**（disp32 即这 4 字节字面量）；这样 A1/A3、modrm disp32、FF15/FF05 全覆盖，而 `[reg+disp]` 错位解码被机械排除。无合法绝对操作数者退回普通覆盖解码并标 LITERAL_ONLY。
- 分类口径: FF15 / FF05 → INDIRECT（按卡定义）; FF0D(dec) 与 83/01/29 等 RMW → WRITE; FF35(push [slot]) 与 8B/A1/3B/39 读 → READ。

- pefile: OK (2024.8.26) ; capstone: OK (5.0.7)

## 1. 二进制与节表

- path: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- size: 4825360 bytes
- sha256 measured: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 match: **True**
- ImageBase: 0x00400000 ; Machine: 0x014C ; Characteristics: 0x032F

| Section | VA | RVA | PointerToRawData | SizeOfRawData | VirtualSize | raw sha256 |
|---|---|---|---|---|---|---|
| .text | 0x00401000 | 0x00001000 | 0x00001000 | 0x003E0000 | 0x003DF38D | `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738` |
| .rdata | 0x007E1000 | 0x003E1000 | 0x003E1000 | 0x00031000 | 0x00030074 | `efce5b84ebf6fbb2dce20c3a065b35c5681e41fdd5185b10fcde17d21974d2d7` |
| .data | 0x00812000 | 0x00412000 | 0x00412000 | 0x0006C000 | 0x00367BE4 | `c67eaa0fffa56fe7f2ef2eaaccfd1e1c7e0b5078cc36666a9c674323d7d5d465` |
| .rsrc | 0x00B7A000 | 0x0077A000 | 0x0047E000 | 0x00019000 | 0x00018128 | `02259fd60cbdbd5b7526e51618f4f7058837bda1a4c8f3df1d93481d97a5a31b` |
| .detour | 0x00B93000 | 0x00793000 | 0x00497000 | 0x00003000 | 0x00002718 | `5caa9431b4fca0b07f12e1d2154d4b36bb01649c6ce7357f8249b93a616a4ab5` |

## 2. 全 .text 4 字节小端常量穷举扫描

扫描区: .text VA 0x00401000..0x007E1000, raw 0x00001000..0x003E1000, 长度 4063232 字节
纯字节 bytes.find 找小端常量；每命中仅对 [off-16,off+4] 逐起点 detail 解码（最多17条/命中，随用随弃）。全节未开 detail。

### slot 0x00B78B94

- 字面出现次数: **16**
- 分类统计: INDIRECT=1, READ=12, WRITE=3
- 有绝对操作数候选的命中: 16

| # | 常量VA | 指令VA | 起点偏移(相对常量VA) | disp32字段偏移 | 原始字节 | 指令 | 分类 | 操作数 |
|---|---|---|---|---|---|---|---|---|
| 1 | 0x007CF6F2 | 0x007CF6F0 | -2 | 2 | `391d948bb700` | `cmp dword ptr [0xb78b94], ebx` | READ | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 2 | 0x007CF73B | 0x007CF739 | -2 | 2 | `3b1d948bb700` | `cmp ebx, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 3 | 0x007CF7A5 | 0x007CF7A3 | -2 | 2 | `8325948bb70000` | `and dword ptr [0xb78b94], 0` | WRITE | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 4 | 0x007CF7BE | 0x007CF7BD | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 5 | 0x007CFAB3 | 0x007CFAB2 | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 6 | 0x007CFAE3 | 0x007CFAE1 | -2 | 2 | `ff0d948bb700` | `dec dword ptr [0xb78b94]` | WRITE | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 7 | 0x007CFB1A | 0x007CFB19 | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 8 | 0x007CFE1D | 0x007CFE1C | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 9 | 0x007CFE5B | 0x007CFE5A | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 10 | 0x007CFEBE | 0x007CFEBC | -2 | 2 | `ff05948bb700` | `inc dword ptr [0xb78b94]` | INDIRECT | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 11 | 0x007D033D | 0x007D033B | -2 | 2 | `833d948bb70001` | `cmp dword ptr [0xb78b94], 1` | READ | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 12 | 0x007D0356 | 0x007D0355 | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 13 | 0x007D0383 | 0x007D0381 | -2 | 2 | `ff0d948bb700` | `dec dword ptr [0xb78b94]` | WRITE | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 14 | 0x007D0399 | 0x007D0398 | -1 | 1 | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |
| 15 | 0x007D03C9 | 0x007D03C7 | -2 | 2 | `393d948bb700` | `cmp dword ptr [0xb78b94], edi` | READ | op0 base=0 index=0 disp=0x00B78B94 [ABS] |
| 16 | 0x007D0670 | 0x007D066E | -2 | 2 | `3b05948bb700` | `cmp eax, dword ptr [0xb78b94]` | READ | op1 base=0 index=0 disp=0x00B78B94 [ABS] |

### slot 0x00B78B98

- 字面出现次数: **13**
- 分类统计: READ=11, WRITE=2
- 有绝对操作数候选的命中: 13

| # | 常量VA | 指令VA | 起点偏移(相对常量VA) | disp32字段偏移 | 原始字节 | 指令 | 分类 | 操作数 |
|---|---|---|---|---|---|---|---|---|
| 1 | 0x007CF700 | 0x007CF6FF | -1 | 1 | `a1988bb700` | `mov eax, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 2 | 0x007CF745 | 0x007CF743 | -2 | 2 | `ff35988bb700` | `push dword ptr [0xb78b98]` | READ | op0 base=0 index=0 disp=0x00B78B98 [ABS] |
| 3 | 0x007CF795 | 0x007CF794 | -1 | 1 | `a3988bb700` | `mov dword ptr [0xb78b98], eax` | WRITE | op0 base=0 index=0 disp=0x00B78B98 [ABS] |
| 4 | 0x007CF7C6 | 0x007CF7C5 | -1 | 1 | `a1988bb700` | `mov eax, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 5 | 0x007CFAB9 | 0x007CFAB7 | -2 | 2 | `8b15988bb700` | `mov edx, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 6 | 0x007CFAF4 | 0x007CFAF2 | -2 | 2 | `8b0d988bb700` | `mov ecx, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 7 | 0x007CFB20 | 0x007CFB1E | -2 | 2 | `8b15988bb700` | `mov edx, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 8 | 0x007CFE39 | 0x007CFE37 | -2 | 2 | `ff35988bb700` | `push dword ptr [0xb78b98]` | READ | op0 base=0 index=0 disp=0x00B78B98 [ABS] |
| 9 | 0x007CFE56 | 0x007CFE55 | -1 | 1 | `a3988bb700` | `mov dword ptr [0xb78b98], eax` | WRITE | op0 base=0 index=0 disp=0x00B78B98 [ABS] |
| 10 | 0x007CFE61 | 0x007CFE5F | -2 | 2 | `8b0d988bb700` | `mov ecx, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 11 | 0x007D035C | 0x007D035A | -2 | 2 | `8b15988bb700` | `mov edx, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |
| 12 | 0x007D03A9 | 0x007D03A7 | -2 | 2 | `ff35988bb700` | `push dword ptr [0xb78b98]` | READ | op0 base=0 index=0 disp=0x00B78B98 [ABS] |
| 13 | 0x007D03C1 | 0x007D03BF | -2 | 2 | `8b1d988bb700` | `mov ebx, dword ptr [0xb78b98]` | READ | op1 base=0 index=0 disp=0x00B78B98 [ABS] |

## 3. 全部 WRITE 命中逐条清单 + 函数边界估计 + 前后 0x20 字节 detail

### slot 0x00B78B94

实测 WRITE 命中数: **3**

#### WRITE @ 指令VA 0x007CF7A3 （目标槽 0x00B78B94，常量VA 0x007CF7A5）
- 指令: `0x007CF7A3  8325948bb70000  and dword ptr [0xb78b94], 0`
- 函数起点估计(向前找序言): 0x007CF38F
- 函数终点估计(向后找 ret/填充): 0x007CF7C8
- 落在 0x7CF7E8..0x7CFB12: 否 ; 落在 0x7CFE1C 起功能区: 否
- 前后 detail 窗口(已对齐到指令起点): 0x007CF783..0x007CF7E3

```
0x007CF783  006a00                   add byte ptr [edx], ch
0x007CF786  ff359c8bb700             push dword ptr [0xb78b9c]
0x007CF78C  ff1578127e00             call dword ptr [0x7e1278]
0x007CF792  85c0                     test eax, eax
0x007CF794  a3988bb700               mov dword ptr [0xb78b98], eax
0x007CF799  7501                     jne 0x7cf79c
0x007CF79B  c3                       ret 
0x007CF79C  8325908bb70000           and dword ptr [0xb78b90], 0
0x007CF7A3  8325948bb70000           and dword ptr [0xb78b94], 0  <== WRITE
0x007CF7AA  6a01                     push 1
0x007CF7AC  a38c8bb700               mov dword ptr [0xb78b8c], eax
0x007CF7B1  c705848bb70010000000     mov dword ptr [0xb78b84], 0x10
0x007CF7BB  58                       pop eax
0x007CF7BC  c3                       ret 
0x007CF7BD  a1948bb700               mov eax, dword ptr [0xb78b94]
0x007CF7C2  8d0c80                   lea ecx, [eax + eax*4]
0x007CF7C5  a1988bb700               mov eax, dword ptr [0xb78b98]
0x007CF7CA  8d0c88                   lea ecx, [eax + ecx*4]
0x007CF7CD  3bc1                     cmp eax, ecx
0x007CF7CF  7314                     jae 0x7cf7e5
0x007CF7D1  8b542404                 mov edx, dword ptr [esp + 4]
0x007CF7D5  2b500c                   sub edx, dword ptr [eax + 0xc]
0x007CF7D8  81fa00001000             cmp edx, 0x100000
0x007CF7DE  7207                     jb 0x7cf7e7
0x007CF7E0  83c014                   add eax, 0x14
```

#### WRITE @ 指令VA 0x007CFAE1 （目标槽 0x00B78B94，常量VA 0x007CFAE3）
- 指令: `0x007CFAE1  ff0d948bb700  dec dword ptr [0xb78b94]`
- 函数起点估计(向前找序言): 0x007CFA20
- 函数终点估计(向后找 ret/填充): 0x007CFB7E
- 落在 0x7CF7E8..0x7CFB12: 是 ; 落在 0x7CFE1C 起功能区: 否
- 前后 detail 窗口(已对齐到指令起点): 0x007CFAC1..0x007CFB1E

```
0x007CFAC1  e002                     loopne 0x7cfac5
0x007CFAC3  8bc8                     mov ecx, eax
0x007CFAC5  a1908bb700               mov eax, dword ptr [0xb78b90]
0x007CFACA  2bc8                     sub ecx, eax
0x007CFACC  8d4c11ec                 lea ecx, [ecx + edx - 0x14]
0x007CFAD0  51                       push ecx
0x007CFAD1  8d4814                   lea ecx, [eax + 0x14]
0x007CFAD4  51                       push ecx
0x007CFAD5  50                       push eax
0x007CFAD6  e8b5a5ffff               call 0x7ca090
0x007CFADB  8b4508                   mov eax, dword ptr [ebp + 8]
0x007CFADE  83c40c                   add esp, 0xc
0x007CFAE1  ff0d948bb700             dec dword ptr [0xb78b94]  <== WRITE
0x007CFAE7  3b05908bb700             cmp eax, dword ptr [0xb78b90]
0x007CFAED  7603                     jbe 0x7cfaf2
0x007CFAEF  83e814                   sub eax, 0x14
0x007CFAF2  8b0d988bb700             mov ecx, dword ptr [0xb78b98]
0x007CFAF8  890d8c8bb700             mov dword ptr [0xb78b8c], ecx
0x007CFAFE  eb03                     jmp 0x7cfb03
0x007CFB00  8b4508                   mov eax, dword ptr [ebp + 8]
0x007CFB03  a3908bb700               mov dword ptr [0xb78b90], eax
0x007CFB08  8935888bb700             mov dword ptr [0xb78b88], esi
0x007CFB0E  5f                       pop edi
0x007CFB0F  5e                       pop esi
0x007CFB10  5b                       pop ebx
0x007CFB11  c9                       leave 
0x007CFB12  c3                       ret 
0x007CFB13  55                       push ebp
0x007CFB14  8bec                     mov ebp, esp
0x007CFB16  83ec14                   sub esp, 0x14
0x007CFB19  a1948bb700               mov eax, dword ptr [0xb78b94]
```

#### WRITE @ 指令VA 0x007D0381 （目标槽 0x00B78B94，常量VA 0x007D0383）
- 指令: `0x007D0381  ff0d948bb700  dec dword ptr [0xb78b94]`
- 函数起点估计(向前找序言): 0x007D0311
- 函数终点估计(向后找 ret/填充): 0x007D0385
- 落在 0x7CF7E8..0x7CFB12: 否 ; 落在 0x7CFE1C 起功能区: 否
- 前后 detail 窗口(已对齐到指令起点): 0x007D0361..0x007D03BF

```
0x007D0361  0480                     add al, 0x80
0x007D0363  c1e002                   shl eax, 2
0x007D0366  8bc8                     mov ecx, eax
0x007D0368  a1908bb700               mov eax, dword ptr [0xb78b90]
0x007D036D  2bc8                     sub ecx, eax
0x007D036F  8d4c11ec                 lea ecx, [ecx + edx - 0x14]
0x007D0373  51                       push ecx
0x007D0374  8d4814                   lea ecx, [eax + 0x14]
0x007D0377  51                       push ecx
0x007D0378  50                       push eax
0x007D0379  e8129dffff               call 0x7ca090
0x007D037E  83c40c                   add esp, 0xc
0x007D0381  ff0d948bb700             dec dword ptr [0xb78b94]  <== WRITE
0x007D0387  8325908bb70000           and dword ptr [0xb78b90], 0
0x007D038E  c3                       ret 
0x007D038F  55                       push ebp
0x007D0390  8bec                     mov ebp, esp
0x007D0392  81ec3c010000             sub esp, 0x13c
0x007D0398  a1948bb700               mov eax, dword ptr [0xb78b94]
0x007D039D  53                       push ebx
0x007D039E  56                       push esi
0x007D039F  57                       push edi
0x007D03A0  8d0480                   lea eax, [eax + eax*4]
0x007D03A3  c1e002                   shl eax, 2
0x007D03A6  50                       push eax
0x007D03A7  ff35988bb700             push dword ptr [0xb78b98]
0x007D03AD  ff159c127e00             call dword ptr [0x7e129c]
0x007D03B3  85c0                     test eax, eax
0x007D03B5  7408                     je 0x7d03bf
0x007D03B7  83c8ff                   or eax, 0xffffffff
0x007D03BA  e9bd020000               jmp 0x7d067c
```

### slot 0x00B78B98

实测 WRITE 命中数: **2**

#### WRITE @ 指令VA 0x007CF794 （目标槽 0x00B78B98，常量VA 0x007CF795）
- 指令: `0x007CF794  a3988bb700  mov dword ptr [0xb78b98], eax`
- 函数起点估计(向前找序言): 0x007CF38F
- 函数终点估计(向后找 ret/填充): 0x007CF7C8
- 落在 0x7CF7E8..0x7CFB12: 否 ; 落在 0x7CFE1C 起功能区: 否
- 前后 detail 窗口(已对齐到指令起点): 0x007CF774..0x007CF7D1

```
0x007CF774  c0c36a                   rol bl, 0x6a
0x007CF777  01a384c58700             add dword ptr [ebx + 0x87c584], esp
0x007CF77D  58                       pop eax
0x007CF77E  c3                       ret 
0x007CF77F  6840010000               push 0x140
0x007CF784  6a00                     push 0
0x007CF786  ff359c8bb700             push dword ptr [0xb78b9c]
0x007CF78C  ff1578127e00             call dword ptr [0x7e1278]
0x007CF792  85c0                     test eax, eax
0x007CF794  a3988bb700               mov dword ptr [0xb78b98], eax  <== WRITE
0x007CF799  7501                     jne 0x7cf79c
0x007CF79B  c3                       ret 
0x007CF79C  8325908bb70000           and dword ptr [0xb78b90], 0
0x007CF7A3  8325948bb70000           and dword ptr [0xb78b94], 0
0x007CF7AA  6a01                     push 1
0x007CF7AC  a38c8bb700               mov dword ptr [0xb78b8c], eax
0x007CF7B1  c705848bb70010000000     mov dword ptr [0xb78b84], 0x10
0x007CF7BB  58                       pop eax
0x007CF7BC  c3                       ret 
0x007CF7BD  a1948bb700               mov eax, dword ptr [0xb78b94]
0x007CF7C2  8d0c80                   lea ecx, [eax + eax*4]
0x007CF7C5  a1988bb700               mov eax, dword ptr [0xb78b98]
0x007CF7CA  8d0c88                   lea ecx, [eax + ecx*4]
0x007CF7CD  3bc1                     cmp eax, ecx
0x007CF7CF  7314                     jae 0x7cf7e5
```

#### WRITE @ 指令VA 0x007CFE55 （目标槽 0x00B78B98，常量VA 0x007CFE56）
- 指令: `0x007CFE55  a3988bb700  mov dword ptr [0xb78b98], eax`
- 函数起点估计(向前找序言): 0x007CFDBA
- 函数终点估计(向后找 ret/填充): 0x007CFF44
- 落在 0x7CF7E8..0x7CFB12: 否 ; 落在 0x7CFE1C 起功能区: 是
- 前后 detail 窗口(已对齐到指令起点): 0x007CFE35..0x007CFE92

```
0x007CFE35  0250ff                   add dl, byte ptr [eax - 1]
0x007CFE38  35988bb700               xor eax, 0xb78b98
0x007CFE3D  57                       push edi
0x007CFE3E  ff359c8bb700             push dword ptr [0xb78b9c]
0x007CFE44  ff15a4127e00             call dword ptr [0x7e12a4]
0x007CFE4A  3bc7                     cmp eax, edi
0x007CFE4C  7461                     je 0x7cfeaf
0x007CFE4E  8305848bb70010           add dword ptr [0xb78b84], 0x10
0x007CFE55  a3988bb700               mov dword ptr [0xb78b98], eax  <== WRITE
0x007CFE5A  a1948bb700               mov eax, dword ptr [0xb78b94]
0x007CFE5F  8b0d988bb700             mov ecx, dword ptr [0xb78b98]
0x007CFE65  68c4410000               push 0x41c4
0x007CFE6A  6a08                     push 8
0x007CFE6C  8d0480                   lea eax, [eax + eax*4]
0x007CFE6F  ff359c8bb700             push dword ptr [0xb78b9c]
0x007CFE75  8d3481                   lea esi, [ecx + eax*4]
0x007CFE78  ff1578127e00             call dword ptr [0x7e1278]
0x007CFE7E  3bc7                     cmp eax, edi
0x007CFE80  894610                   mov dword ptr [esi + 0x10], eax
0x007CFE83  742a                     je 0x7cfeaf
0x007CFE85  6a04                     push 4
0x007CFE87  6800200000               push 0x2000
0x007CFE8C  6800001000               push 0x100000
0x007CFE91  57                       push edi
```

## 4. .data 节 0xB78B80..0xB78BA4 u32 小端表
- .data VA=0x00812000 raw=0x00412000 SizeOfRawData=0x0006C000 VirtualSize=0x00367BE4

| VA | file off | 状态 | u32 | hex |
|---|---|---|---|---|
| 0x00B78B80 | 0x00778B80 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B84 | 0x00778B84 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B88 | 0x00778B88 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B8C | 0x00778B8C | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B90 | 0x00778B90 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B94 | 0x00778B94 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B98 | 0x00778B98 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78B9C | 0x00778B9C | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78BA0 | 0x00778BA0 | BSS_TAIL(load=0) | 0 | 0x00000000 |
| 0x00B78BA4 | 0x00778BA4 | BSS_TAIL(load=0) | 0 | 0x00000000 |

## 5. 正控 / 反控

- 正控 直接解码 0x007CFE55: 0x007CFE55 `a3988bb700` `mov dword ptr [0xb78b98], eax`
- 正控 全节扫描命中 常量VA=0x7CFE56 → 指令VA=0x7CFE55 且分类 WRITE: True
- 正控 总判定: **PASS**
- 上下文 0x7CFE4E (R451 观察): `add dword ptr [0xb78b84], 0x10`

- 反控 错锚/随机常量 0x00B78B95 字面计数: **0**
- 反控 错锚/随机常量 0x00B78B99 字面计数: **0**
- 反控 错锚/随机常量 0xDEADBEEF 字面计数: **0**
- 反控 总判定: **PASS**

## 6. 裁定

- 0xB78B94: WRITE=3 INDIRECT=1
- 0xB78B98: WRITE=2 INDIRECT=0
- 0xB78B94 全部 WRITE: [('0x007CF7A3', 'and dword ptr [0xb78b94], 0', '8325948bb70000'), ('0x007CFAE1', 'dec dword ptr [0xb78b94]', 'ff0d948bb700'), ('0x007D0381', 'dec dword ptr [0xb78b94]', 'ff0d948bb700')]
- 0xB78B98 全部 WRITE: [('0x007CF794', 'mov dword ptr [0xb78b98], eax', 'a3988bb700'), ('0x007CFE55', 'mov dword ptr [0xb78b98], eax', 'a3988bb700')]
- 0xB78B94 INDIRECT: [('0x007CFEBC', 'inc dword ptr [0xb78b94]')]
- 0xB78B98 INDIRECT: []
- 裁定: **H1（成立）**
- 对 R448 H2 的处理: 两槽均有显式写者。0xB78B98 的 A3 写者 0x7CFE55 / 0x7CF794 `mov [0xB78B98],eax` 实测存在；0xB78B94 亦有显式 RMW 写者。R448 的“两槽为零写者只读边界常量”结论 **撤回**。

### 仍缺证据
- 纯静态扫描：未做运行期写断点验证，无法区分“静态存在写者但运行时不可达”。
- 函数边界为字节启发式估计（序言/ret），未做完整 CFG / 符号恢复；精确函数归属需 win-main 节点动态或 Ghidra 复核。
- 未覆盖“先把槽地址装入寄存器再 `[reg]` 写”的间接形式（卡面全编码口径只含字面 disp32 / A1/A3 / FF15/FF05）。
- 未对 0xB78B84 等相邻槽做完整写者普查，仅记录 R451 上下文 0x7CFE4E。
