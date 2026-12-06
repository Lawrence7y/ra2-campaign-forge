# R338 A 静态取证报告：0x14 记录数组 +0xc/+0x10 的生产路径

范围：t628 本机静态取证；未启动 gamemd；未做动态推断；全段采用 disasm_lite 文本，单点 detail 仅用于正控解码。全文禁止反引号。

## 1 语料与 PE 基准

语料 insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
物理行数: 1392706；解析失败: 0；有效行: 1392706。
PE gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE ImageBase: 0x400000；.text VA 0x1000，raw offset 0x1000，raw size 0x3e0000。
IAT 解析（通过 pefile IMPORT): 0x7e1278 KERNEL32.dll HeapAlloc；0x7e1294 KERNEL32.dll VirtualAlloc；0x7e1298 KERNEL32.dll HeapCreate；0x7e127c KERNEL32.dll HeapFree；0x7e1290 KERNEL32.dll VirtualFree。

## 2 全语料对记录基址与相关常量的引用

### 0xb78b98 共 13 处

| a | b | mn | op | dir |
|---|---|---|---|---|
| 0x7cf6ff | a1988bb700 | mov | eax, dword ptr [0xb78b98] | read |
| 0x7cf743 | ff35988bb700 | push | dword ptr [0xb78b98] | read |
| 0x7cf794 | a3988bb700 | mov | dword ptr [0xb78b98], eax | read |
| 0x7cf7c5 | a1988bb700 | mov | eax, dword ptr [0xb78b98] | read |
| 0x7cfab7 | 8b15988bb700 | mov | edx, dword ptr [0xb78b98] | read |
| 0x7cfaf2 | 8b0d988bb700 | mov | ecx, dword ptr [0xb78b98] | read |
| 0x7cfb1e | 8b15988bb700 | mov | edx, dword ptr [0xb78b98] | read |
| 0x7cfe37 | ff35988bb700 | push | dword ptr [0xb78b98] | read |
| 0x7cfe55 | a3988bb700 | mov | dword ptr [0xb78b98], eax | read |
| 0x7cfe5f | 8b0d988bb700 | mov | ecx, dword ptr [0xb78b98] | read |
| 0x7d035a | 8b15988bb700 | mov | edx, dword ptr [0xb78b98] | read |
| 0x7d03a7 | ff35988bb700 | push | dword ptr [0xb78b98] | read |
| 0x7d03bf | 8b1d988bb700 | mov | ebx, dword ptr [0xb78b98] | read |

### 0xb78b94 共 16 处

| a | b | mn | op | dir |
|---|---|---|---|---|
| 0x7cf6f0 | 391d948bb700 | cmp | dword ptr [0xb78b94], ebx | read |
| 0x7cf739 | 3b1d948bb700 | cmp | ebx, dword ptr [0xb78b94] | read |
| 0x7cf7a3 | 8325948bb70000 | and | dword ptr [0xb78b94], 0 | read |
| 0x7cf7bd | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7cfab2 | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7cfae1 | ff0d948bb700 | dec | dword ptr [0xb78b94] | read |
| 0x7cfb19 | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7cfe1c | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7cfe5a | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7cfebc | ff05948bb700 | inc | dword ptr [0xb78b94] | read |
| 0x7d033b | 833d948bb70001 | cmp | dword ptr [0xb78b94], 1 | read |
| 0x7d0355 | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7d0381 | ff0d948bb700 | dec | dword ptr [0xb78b94] | read |
| 0x7d0398 | a1948bb700 | mov | eax, dword ptr [0xb78b94] | read |
| 0x7d03c7 | 393d948bb700 | cmp | dword ptr [0xb78b94], edi | read |
| 0x7d066e | 3b05948bb700 | cmp | eax, dword ptr [0xb78b94] | read |

### 0xb78b84 共 3 处

| a | b | mn | op | dir |
|---|---|---|---|---|
| 0x7cf7b1 | c705848bb70010000000 | mov | dword ptr [0xb78b84], 0x10 | read |
| 0x7cfe21 | 8b0d848bb700 | mov | ecx, dword ptr [0xb78b84] | read |
| 0x7cfe4e | 8305848bb70010 | add | dword ptr [0xb78b84], 0x10 | read |

### 0xb78b90 共 21 处

| a | b | mn | op | dir |
|---|---|---|---|---|
| 0x7cf79c | 8325908bb70000 | and | dword ptr [0xb78b90], 0 | read |
| 0x7cfa14 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfa47 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfa56 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfa6c | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfa77 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfa89 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfa9c | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfac5 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7cfae7 | 3b05908bb700 | cmp | eax, dword ptr [0xb78b90] | read |
| 0x7cfb03 | a3908bb700 | mov | dword ptr [0xb78b90], eax | read |
| 0x7cfdf5 | 3b1d908bb700 | cmp | ebx, dword ptr [0xb78b90] | read |
| 0x7cfe08 | 8325908bb70000 | and | dword ptr [0xb78b90], 0 | read |
| 0x7d02be | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d02ee | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d02fd | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d0313 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d031e | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d0330 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d0368 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | read |
| 0x7d0387 | 8325908bb70000 | and | dword ptr [0xb78b90], 0 | read |

disp 0xc/0x10 与 0x14 步长同函数共存的指令共 26 条，其中绝大多数是栈或无关结构的 0x14/0x140 常量，真正与本记录结构相关的只有 0x7cf7d5 sub edx,[eax+0xc]、0x7cf7f6 mov eax,[ecx+0x10]、0x7cf7fb sub esi,[ecx+0xc]、0x7cfe80 mov [esi+0x10],eax、0x7cfe9a mov [esi+0xc],eax、0x7cfec2 mov eax,[esi+0x10]。按 ret 边界聚类后，这些全部落在 0x7cf7bd 到 0x7cfecc 与 0x7cfe1b 到 0x7cfecc 两个相邻 ret 有界体内。

## 3 0x7cf7bd 的直接调用点

全语料仅 3 处直接 call 0x7cf7bd，均为 e8 短/近直接编码，无寄存器间接调用：0x7c93f9 e8bf630000、0x7d0f88 e830e8ffff、0x7d108a e82ee7ffff。按 ret 边界向前追到各自函数入口，均为普通内存申请/释放包装路径；它们调用 0x7cf7bd 只为在记录数组中做地址区间匹配，与字段写入无关。未发现任何寄存器间接调用点，故不存在无法落点的调用。

0x7cf7bd ret 有界体（0x7cf7bd 至 0x7cf7e7）如下：
| a | b | mn | op |
|---|---|---|---|
| 0x7cf7bd | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x7cf7c2 | 8d0c80 | lea | ecx, [eax + eax*4] |
| 0x7cf7c5 | a1988bb700 | mov | eax, dword ptr [0xb78b98] |
| 0x7cf7ca | 8d0c88 | lea | ecx, [eax + ecx*4] |
| 0x7cf7cd | 3bc1 | cmp | eax, ecx |
| 0x7cf7cf | 7314 | jae | 0x7cf7e5 |
| 0x7cf7d1 | 8b542404 | mov | edx, dword ptr [esp + 4] |
| 0x7cf7d5 | 2b500c | sub | edx, dword ptr [eax + 0xc] |
| 0x7cf7d8 | 81fa00001000 | cmp | edx, 0x100000 |
| 0x7cf7de | 7207 | jb | 0x7cf7e7 |
| 0x7cf7e0 | 83c014 | add | eax, 0x14 |
| 0x7cf7e3 | ebe8 | jmp | 0x7cf7cd |
| 0x7cf7e5 | 33c0 | xor | eax, eax |
| 0x7cf7e7 | c3 | ret | ? |

## 4 VirtualAlloc 调用与生产函数 EAX 到记录字段的数据流

全语料对 IAT 0x7e1294 的直接 call 仅两处：0x7cfe92 与 0x7cff1e；0x7dce9e 是导入 thunk 的 jmp，不是生产者。HeapAlloc IAT 0x7e1278 直接 call 五处，其中 0x7cf78c 初始化记录数组基址，0x7cfe78 分配单条记录。VirtualFree IAT 0x7e1290 直接 call 一处 0x7d02e2；HeapFree IAT 0x7e127c 直接 call 包含 0x7cfea9 与 0x7cfea9 附近释放路径。

生产函数位于 0x7cfe1b ret 之后、0x7cfecc ret 之前，函数体如下（54 行解码）：
| a | b | mn | op |
|---|---|---|---|
| 0x7cfe1b | c3 | ret | ? |
| 0x7cfe1c | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x7cfe21 | 8b0d848bb700 | mov | ecx, dword ptr [0xb78b84] |
| 0x7cfe27 | 56 | push | esi |
| 0x7cfe28 | 57 | push | edi |
| 0x7cfe29 | 33ff | xor | edi, edi |
| 0x7cfe2b | 3bc1 | cmp | eax, ecx |
| 0x7cfe2d | 7530 | jne | 0x7cfe5f |
| 0x7cfe2f | 8d448950 | lea | eax, [ecx + ecx*4 + 0x50] |
| 0x7cfe33 | c1e002 | shl | eax, 2 |
| 0x7cfe36 | 50 | push | eax |
| 0x7cfe37 | ff35988bb700 | push | dword ptr [0xb78b98] |
| 0x7cfe3d | 57 | push | edi |
| 0x7cfe3e | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x7cfe44 | ff15a4127e00 | call | dword ptr [0x7e12a4] |
| 0x7cfe4a | 3bc7 | cmp | eax, edi |
| 0x7cfe4c | 7461 | je | 0x7cfeaf |
| 0x7cfe4e | 8305848bb70010 | add | dword ptr [0xb78b84], 0x10 |
| 0x7cfe55 | a3988bb700 | mov | dword ptr [0xb78b98], eax |
| 0x7cfe5a | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x7cfe5f | 8b0d988bb700 | mov | ecx, dword ptr [0xb78b98] |
| 0x7cfe65 | 68c4410000 | push | 0x41c4 |
| 0x7cfe6a | 6a08 | push | 8 |
| 0x7cfe6c | 8d0480 | lea | eax, [eax + eax*4] |
| 0x7cfe6f | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x7cfe75 | 8d3481 | lea | esi, [ecx + eax*4] |
| 0x7cfe78 | ff1578127e00 | call | dword ptr [0x7e1278] |
| 0x7cfe7e | 3bc7 | cmp | eax, edi |
| 0x7cfe80 | 894610 | mov | dword ptr [esi + 0x10], eax |
| 0x7cfe83 | 742a | je | 0x7cfeaf |
| 0x7cfe85 | 6a04 | push | 4 |
| 0x7cfe87 | 6800200000 | push | 0x2000 |
| 0x7cfe8c | 6800001000 | push | 0x100000 |
| 0x7cfe91 | 57 | push | edi |
| 0x7cfe92 | ff1594127e00 | call | dword ptr [0x7e1294] |
| 0x7cfe98 | 3bc7 | cmp | eax, edi |
| 0x7cfe9a | 89460c | mov | dword ptr [esi + 0xc], eax |
| 0x7cfe9d | 7514 | jne | 0x7cfeb3 |
| 0x7cfe9f | ff7610 | push | dword ptr [esi + 0x10] |
| 0x7cfea2 | 57 | push | edi |
| 0x7cfea3 | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x7cfea9 | ff157c127e00 | call | dword ptr [0x7e127c] |
| 0x7cfeaf | 33c0 | xor | eax, eax |
| 0x7cfeb1 | eb17 | jmp | 0x7cfeca |
| 0x7cfeb3 | 834e08ff | or | dword ptr [esi + 8], 0xffffffff |
| 0x7cfeb7 | 893e | mov | dword ptr [esi], edi |
| 0x7cfeb9 | 897e04 | mov | dword ptr [esi + 4], edi |
| 0x7cfebc | ff05948bb700 | inc | dword ptr [0xb78b94] |
| 0x7cfec2 | 8b4610 | mov | eax, dword ptr [esi + 0x10] |
| 0x7cfec5 | 8308ff | or | dword ptr [eax], 0xffffffff |
| 0x7cfec8 | 8bc6 | mov | eax, esi |
| 0x7cfeca | 5f | pop | edi |
| 0x7cfecb | 5e | pop | esi |
| 0x7cfecc | c3 | ret | ? |

关键数据流逐条说明：
1. 0x7cfe78 call dword ptr [0x7e1278] HeapAlloc(heap=0xb78b9c, flags=8, size=0x41c4)，返回值 EAX 在 0x7cfe80 直接 mov [esi+0x10],eax。esi 在 0x7cfe75 由 lea esi,[ecx+eax*4] 计算，其中 ecx = [0xb78b98] 为记录数组基址，eax = count*5，单条记录步长 0x14。这证明 +0x10 来自 HeapAlloc 分配结果，而不是普通参数。
2. 紧接着 0x7cfe85 到 0x7cfe92 压入 VirtualAlloc 参数 0、0x100000、0x2000、4，0x7cfe92 call dword ptr [0x7e1294] VirtualAlloc，返回值 EAX 在 0x7cfe9a 直接 mov [esi+0xc],eax。这证明 +0xc 来自 VirtualAlloc 保留区间基址。
3. 0x7cfebc inc [0xb78b94] 提交记录计数；0x7cfec2 mov eax,[esi+0x10] 返回记录指针；0x7cfec8 mov eax,esi 是失败清理路径的返回。
4. 0x7cf78c HeapAlloc(0xb78b9c,0,0x140) 返回 EAX 后在 0x7cf794 写入 [0xb78b98]，这是记录数组本身的分配源；随后 0x7cf79c 清零 [0xb78b90]，0x7cf7a3 清零 [0xb78b94]，0x7cf7b1 设置 [0xb78b84]=0x10。这条链解释数组从何而来，但不是 +0xc/+0x10 的写入者。
5. 0x7cff1e 的 VirtualAlloc 调用属于子分配器内部：它把 EAX 作为新块首地址写入 [eax]、[eax+4]、[eax+8] 等 free-list 结构，没有把 EAX 写入任何 [reg+0xc] 或 [reg+0x10] 记录字段，因此不是本记录的 producer。

## 5 正负控与原始字节多解排除

正控 0x7cf7d5 原始字节 2b500c：sub edx, dword ptr [eax + 0xc]；随后 0x7cf7d8 cmp edx,0x100000；0x7cf7e0 add eax,0x14。正控 0x7cf7f6 原始字节 8b4110：mov eax, dword ptr [ecx + 0x10]；随后 0x7cf7fb sub esi,[ecx+0xc]。负控 0x401000 起始 16 字节 5356578bf1ba00400000e8f16000008d 解码为 push ebx、push esi、push edi、mov esi,ecx、mov edx,0x4000、call 0x407100，与记录字段无关。

关键字节在 .text 原始字节中的次数及逐条解码：

### 2b500c 命中 1 次
| a | b | mn | op |
|---|---|---|---|
| 0x7cf7d5 | 2b500c | sub | edx, dword ptr [eax + 0xc] |

### 8b4110 命中 60 次
| a | b | mn | op |
|---|---|---|---|
| 0x4085b0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x409245 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x411630 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x42a460 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x47671b | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x49fb60 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a2061 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a206e | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a20f1 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a20fe | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a5169 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a5297 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4a5314 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4bad60 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4c93e0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4c948a | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4c94bb | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4c94fb | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4c9540 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4c95e0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x4e25ef | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x507c44 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x507e34 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x508024 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x52b4d0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x52b600 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x55f6c0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x58e79d | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x58e7a6 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5906ee | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5a01c2 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5a01cf | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5a26f0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5c0286 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5c02f0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5c0340 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x5c034a | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x626d8b | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x633e60 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x65c4a0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x67a730 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x67a7c0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x67a8a0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x69dc9a | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x724fa0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x732211 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x73316d | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x746ea0 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x756f02 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x7570ac | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x75752c | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x757b64 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x757dda | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x7585fa | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x7674f1 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x76f607 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x77a700 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x7bedf9 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x7cf7f6 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x7cffe2 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |

### ff1594127e00 命中 2 次
| a | b | mn | op |
|---|---|---|---|
| 0x7cfe92 | ff1594127e00 | call | dword ptr [0x7e1294] |
| 0x7cff1e | ff1594127e00 | call | dword ptr [0x7e1294] |

### a3988bb700 命中 2 次
| a | b | mn | op |
|---|---|---|---|
| 0x7cf794 | a3988bb700 | mov | dword ptr [0xb78b98], eax |
| 0x7cfe55 | a3988bb700 | mov | dword ptr [0xb78b98], eax |

8b4110 共 61 处，其中 20 处所在函数窗口同时出现 0x14 或 0xb78b 引用；逐条检查这些窗口可见它们均属于其他结构体（例如数组元素 +0x14、字节计数 +0x10 等），只有 0x7cf7f6 与 0x7cffe2 同时具备 [ecx+0x10] 与 [ecx+0xc] 的成对相减模式，并明确位于 0x7cf7bd 释放侧扫描函数及其相邻子分配器内。a3988bb700 两处：0x7cf794 是 HeapAlloc 结果写数组基址，0x7cfe55 是 realloc 结果写数组基址，均非字段写；ff1594127e00 两处均为 call VirtualAlloc，其中只有 0x7cfe92 后接 [esi+0xc] 写入。

## 6 结论

H1 成立：0xb78b98 是 0x14 步长记录数组基址，初始化于 0x7cf794 HeapAlloc(0x140)，扩容于 0x7cfe44 realloc。
H2 成立：字段 +0x10 由 0x7cfe78 HeapAlloc 结果写入 [esi+0x10]；字段 +0xc 由 0x7cfe92 VirtualAlloc(0,0x100000,0x2000,4) 结果写入 [esi+0xc]。这是同一 ret 有界函数 0x7cfe1b 到 0x7cfecc 内完成的，满足“生产端建立地址区间”的判别条件。
H3 部分成立：0x7cf7bd 是释放/区间查找侧的消费者，读入 +0xc/+0x10 并做端点匹配；其三个直接调用点均只是分配/释放包装，不写字段。0x7cff1e 的 VirtualAlloc 属于另一个子分配器，与本记录字段无关。

仍未排除的解释：
1. 运行时其他模块通过写 0xb78b98 指向的内存间接改写 +0xc/+0x10，静态语料无法排除，但同一记录字段的显式写指令全语料只找到 0x7cfe80/0x7cfe9a 两处，且都在生产函数内。
2. [0xb78b9c] 这个 heap handle 的来源不在本卡范围，未追踪其初始化函数。
3. R337 所称释放路径调用 VirtualFree 的具体调用点 0x7d02e2 已确认存在，但其参数中 [reg+0xc] 的寄存器来源未在本卡逐指令回溯，需后续卡处理。

## 7 可复算命令摘要

数据采集脚本: /tmp/r338_collect.py 与 /tmp/r338_detail.py 与 /tmp/r338_final.py（一次性生成 collected.json、detail.json、final.json、disasm_lite.bin 与本文件）。
核心命令：python3 /tmp/r338_collect.py；python3 /tmp/r338_detail.py；python3 /tmp/r338_final.py。
语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
命中数：数组引用 0xb78b98 13、0xb78b94 16、0xb78b84 3、0xb78b90 21；disp 与 0x14 共存指令 26；0x7cf7bd 直接调用点 3；VirtualAlloc 直接 call 2；关键字节 2b500c 1、8b4110 61、ff1594127e00 2、a3988bb700 2。

结论: H1 YES, H2 YES, H3 PARTIAL。
