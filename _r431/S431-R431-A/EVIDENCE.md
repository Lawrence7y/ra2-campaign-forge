# S431-R431-A 旧表写点目的寄存器 ecx 来源逐 VA 分型 — 证据

> 生成时间（本机）：2026-12-06T17:35:28
> 取证脚本：一次性 `python3` 脚本（capstone detail=True 仅用于 16B/单窗 0x200/0x40 小窗；.text 全段仅用 bytes.find(E8)+rel32 流式解析）
> 实际轮次：24（待主会话回填）　耗时：1.53s（脚本内计时）　OVERTIME：NO（待主会话回填）

## 0. 正/反控（同命令输出）

| 控制 | VA | raw hex | 解码 | 说明 |
|---|---|---|---|---|
| 写正控 | 0x431b78 | `c7002c3a7e00` | `mov [eax], 0x7e3a2c` | raw=c7002c3a7e00，解码 mov [eax],0x7e3a2c（长度 6） |
| 写反控 | 0x431b79 | `002c3a7e00c3` | `add [edx+edi], ch` | 错锚 1 字节，不得解码为同一写；实测 add |

- E8 正控：严格 E8 rel32 口径 `0x431b80` = **251** 个调用点；`0x431b7f` = **0** 个。
- E8 反控：虚构目标 `0x65ca70` = 0 个调用点（非目标，不作为新判据）。

## 1. EXE 校验与段表

- 文件：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`，大小 4825360 字节
- SHA256 实测：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 期望：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` → **MATCH**
- ImageBase：`0x400000`

| 段名 | VA | VSize | RawSize | RawPtr | Characteristics |
|---|---|---|---|---|---|
| .text | 0x401000 | 0x3df38d | 0x3e0000 | 0x1000 | 0x60000020 |
| .rdata | 0x7e1000 | 0x30074 | 0x31000 | 0x3e1000 | 0x40000040 |
| .data | 0x812000 | 0x367be4 | 0x6c000 | 0x412000 | 0xc0000040 |
| .rsrc | 0xb7a000 | 0x18128 | 0x19000 | 0x47e000 | 0x40000040 |
| .detour | 0xb93000 | 0x2718 | 0x3000 | 0x497000 | 0xc0000040 |

## 2. 四个定义点与四个写站点

| 角色 | VA | 12B raw hex | detail 解码（VA hex mnemonic opstr） | 目标寄存器 |
|---|---|---|---|---|
| def | 0x431a32 | `8bf133db83c8ff885e04c746` | `00431a32  8bf1                 mov      esi, ecx` | `esi` |
| write | 0x431a8a | `c7062c3a7e00ff15303a7e00` | `00431a8a  c7062c3a7e00         mov      [esi], 0x7e3a2c` | `dword ptr [esi]` |
| def | 0x431b20 | `8bc183caff33c9884804c740` | `00431b20  8bc1                 mov      eax, ecx` | `eax` |
| write | 0x431b78 | `c7002c3a7e00c39053568bf1` | `00431b78  c7002c3a7e00         mov      [eax], 0x7e3a2c` | `dword ptr [eax]` |
| def | 0x431b82 | `8bf133db8b4630c7062c3a7e` | `00431b82  8bf1                 mov      esi, ecx` | `esi` |
| write | 0x431b89 | `c7062c3a7e003bc37414385e` | `00431b89  c7062c3a7e00         mov      [esi], 0x7e3a2c` | `dword ptr [esi]` |
| def | 0x432612 | `8bf133db8b4630c7062c3a7e` | `00432612  8bf1                 mov      esi, ecx` | `esi` |
| write | 0x432619 | `c7062c3a7e003bc37414385e` | `00432619  c7062c3a7e00         mov      [esi], 0x7e3a2c` | `dword ptr [esi]` |

> 注：0x431b7f 为 misalign，真实入口 0x431b80（见 E8 正控）。0x431b78 写站点 6B 指令 `c7002c3a7e00`。

## 3. 逐站点向前 0x200 字节 ecx 定义链

### def 0x431a32 → write 0x431a8a

```text
00431a90  ff15303a7e00         call     [0x7e3a30]                                 | call 改写 ecx（不可判）
00431aa3  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431aa5  ff5004               call     [eax0x4]                                   | call 改写 ecx（不可判）
00431ae4  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431ae6  ff5004               call     [eax0x4]                                   | call 改写 ecx（不可判）
00431af0  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431af2  e8d9020000           call     0x431dd0                                   | call 改写 ecx（不可判）
00431afa  8b4c240c             mov      ecx, [esp0xc]                              | mov ecx,[reg+disp]（追一层基址） ; 基址=esp, disp=0xc
00431aff  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431b01  e8baaf2200           call     0x65cac0                                   | call 改写 ecx（不可判）
00431b08  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431b0a  ff5204               call     [edx0x4]                                   | call 改写 ecx（不可判）
00431b25  33c9                 xor      ecx, ecx                                   | xor ecx（算术改写）
00431b99  e89f6f3900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
00431ba7  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bb8  e843ae2200           call     0x65ca00                                   | call 改写 ecx（不可判）
00431bed  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bef  ff5014               call     [eax0x14]                                  | call 改写 ecx（不可判）
00431bf8  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bfa  ff522c               call     [edx0x2c]                                  | call 改写 ecx（不可判）
00431c28  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431c2a  ff5040               call     [eax0x40]                                  | call 改写 ecx（不可判）
```

- 主型：**call 改写 ecx（不可判）**
- 首次不可判：00431a90  ff15303a7e00 call (call 改写 ecx（不可判）)

### def 0x431b20 → write 0x431b78

```text
00431b25  33c9                 xor      ecx, ecx                                   | xor ecx（算术改写）
00431b99  e89f6f3900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
00431ba7  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bb8  e843ae2200           call     0x65ca00                                   | call 改写 ecx（不可判）
00431bed  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bef  ff5014               call     [eax0x14]                                  | call 改写 ecx（不可判）
00431bf8  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bfa  ff522c               call     [edx0x2c]                                  | call 改写 ecx（不可判）
00431c28  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431c2a  ff5040               call     [eax0x40]                                  | call 改写 ecx（不可判）
00431c50  8b4e48               mov      ecx, [esi0x48]                             | mov ecx,[reg+disp]（追一层基址） ; 基址=esi, disp=0x48
00431c59  e8b9713900           call     0x7c8e17                                   | call 改写 ecx（不可判）
00431c94  8b4e34               mov      ecx, [esi0x34]                             | mov ecx,[reg+disp]（追一层基址） ; 基址=esi, disp=0x34
00431cab  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431cad  ff5218               call     [edx0x18]                                  | call 改写 ecx（不可判）
00431cb9  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431cbb  ff5028               call     [eax0x28]                                  | call 改写 ecx（不可判）
00431cca  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431ccc  e82fb22200           call     0x65cf00                                   | call 改写 ecx（不可判）
00431cd9  8b4e48               mov      ecx, [esi0x48]                             | mov ecx,[reg+disp]（追一层基址） ; 基址=esi, disp=0x48
00431ceb  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431ced  ff5228               call     [edx0x28]                                  | call 改写 ecx（不可判）
00431d00  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d02  ff501c               call     [eax0x1c]                                  | call 改写 ecx（不可判）
00431d0c  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d0e  e8edb12200           call     0x65cf00                                   | call 改写 ecx（不可判）
```

- 主型：**xor ecx（算术改写）**
- 首次不可判：00431b99  e89f6f3900 call (call 改写 ecx（不可判）)

### def 0x431b82 → write 0x431b89

```text
00431b99  e89f6f3900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
00431ba7  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bb8  e843ae2200           call     0x65ca00                                   | call 改写 ecx（不可判）
00431bed  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bef  ff5014               call     [eax0x14]                                  | call 改写 ecx（不可判）
00431bf8  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431bfa  ff522c               call     [edx0x2c]                                  | call 改写 ecx（不可判）
00431c28  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431c2a  ff5040               call     [eax0x40]                                  | call 改写 ecx（不可判）
00431c50  8b4e48               mov      ecx, [esi0x48]                             | mov ecx,[reg+disp]（追一层基址） ; 基址=esi, disp=0x48
00431c59  e8b9713900           call     0x7c8e17                                   | call 改写 ecx（不可判）
00431c94  8b4e34               mov      ecx, [esi0x34]                             | mov ecx,[reg+disp]（追一层基址） ; 基址=esi, disp=0x34
00431cab  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431cad  ff5218               call     [edx0x18]                                  | call 改写 ecx（不可判）
00431cb9  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431cbb  ff5028               call     [eax0x28]                                  | call 改写 ecx（不可判）
00431cca  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431ccc  e82fb22200           call     0x65cf00                                   | call 改写 ecx（不可判）
00431cd9  8b4e48               mov      ecx, [esi0x48]                             | mov ecx,[reg+disp]（追一层基址） ; 基址=esi, disp=0x48
00431ceb  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431ced  ff5228               call     [edx0x28]                                  | call 改写 ecx（不可判）
00431d00  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d02  ff501c               call     [eax0x1c]                                  | call 改写 ecx（不可判）
00431d0c  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d0e  e8edb12200           call     0x65cf00                                   | call 改写 ecx（不可判）
00431d29  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d2b  ff5224               call     [edx0x24]                                  | call 改写 ecx（不可判）
00431d38  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d3a  ff5240               call     [edx0x40]                                  | call 改写 ecx（不可判）
00431d45  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d47  ff5034               call     [eax0x34]                                  | call 改写 ecx（不可判）
00431d5f  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d61  ff5228               call     [edx0x28]                                  | call 改写 ecx（不可判）
00431d7b  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00431d7d  ff5040               call     [eax0x40]                                  | call 改写 ecx（不可判）
```

- 主型：**call 改写 ecx（不可判）**
- 首次不可判：00431b99  e89f6f3900 call (call 改写 ecx（不可判）)

### def 0x432612 → write 0x432619

```text
00432629  e80f653900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
00432637  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
00432648  e8b3a32200           call     0x65ca00                                   | call 改写 ecx（不可判）
00432655  e8e3643900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
004326b3  e898000000           call     0x432750                                   | call 改写 ecx（不可判）
004326c9  8b4c240c             mov      ecx, [esp0xc]                              | mov ecx,[reg+disp]（追一层基址） ; 基址=esp, disp=0xc
004326d1  8bce                 mov      ecx, esi                                   | mov ecx,esi（寄存器拷贝）
004326e9  e862000000           call     0x432750                                   | call 改写 ecx（不可判）
0043270b  8bcf                 mov      ecx, edi                                   | mov ecx,edi（寄存器拷贝）
0043270d  e8ce732900           call     0x6c9ae0                                   | call 改写 ecx（不可判）
00432713  e825643900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
0043272a  ff15a4157e00         call     [0x7e15a4]                                 | call 改写 ecx（不可判）
00432740  ff15e0117e00         call     [0x7e11e0]                                 | call 改写 ecx（不可判）
00432762  8bcf                 mov      ecx, edi                                   | mov ecx,edi（寄存器拷贝）
00432764  e877732900           call     0x6c9ae0                                   | call 改写 ecx（不可判）
0043276a  e8ce633900           call     0x7c8b3d                                   | call 改写 ecx（不可判）
0043277d  ff15a4157e00         call     [0x7e15a4]                                 | call 改写 ecx（不可判）
0043278f  ff15e0117e00         call     [0x7e11e0]                                 | call 改写 ecx（不可判）
0043279f  e85c48fdff           call     0x407000                                   | call 改写 ecx（不可判）
004327a8  e8f37ffdff           call     0x40a7a0                                   | call 改写 ecx（不可判）
004327b4  ff1590157e00         call     [0x7e1590]                                 | call 改写 ecx（不可判）
004327be  8d4c2454             lea      ecx, [esp0x54]                             | lea ecx,[esp+X]（栈上对象） ; disp=0x54
004327c3  e8b8a22200           call     0x65ca80                                   | call 改写 ecx（不可判）
004327cb  8bc8                 mov      ecx, eax                                   | mov ecx,eax（寄存器拷贝）
004327cd  ff5214               call     [edx0x14]                                  | call 改写 ecx（不可判）
004327d2  8d4c2454             lea      ecx, [esp0x54]                             | lea ecx,[esp+X]（栈上对象） ; disp=0x54
004327d9  e822a22200           call     0x65ca00                                   | call 改写 ecx（不可判）
004327eb  8d8c2480000000       lea      ecx, [esp0x80]                             | lea ecx,[esp+X]（栈上对象） ; disp=0x80
004327f6  8bcf                 mov      ecx, edi                                   | mov ecx,edi（寄存器拷贝）
00432803  e8281c1800           call     0x5b4430                                   | call 改写 ecx（不可判）
```

- 主型：**call 改写 ecx（不可判）**
- 首次不可判：00432629  e80f653900 call (call 改写 ecx（不可判）)

> `mov ecx,[reg+disp]` 的分类行已含一层基址追查（基址寄存器名 + disp）；`mov ecx,[globalVA]` 已给出全局 VA。`call` 一律保守视为 ecx 改写/不可判，未升格为函数指针或符号。

## 4. 0x47ae10 E8 直调点逐 VA 摘要

- 0x431b20 起连续指令（验证 mov eax,ecx → call 0x47ae10 是否紧邻）：
```text
00431b20  8bc1               mov     eax, ecx
00431b22  83caff             or      edx, 0xffffffff
00431b25  33c9               xor     ecx, ecx
00431b27  884804             mov     [eax0x4], cl
00431b2a  c7400801000000     mov     [eax0x8], 0x1
00431b31  89480c             mov     [eax0xc], ecx
00431b34  895010             mov     [eax0x10], edx
```
- 首个 call：（0x431b20 起 24B 内未发现 call；与调度卡描述『mov eax,ecx 后 call 0x47ae10』不符，如实记录）
- 0x431b20 前后各 0x100 的 call 明细见 RUN_LOG.txt 核验；首个 call 实测为 0x431b99 → 0x7c8b3d，非 0x47ae10。0x431b80 的 E8 调用者中无 0x431b00..0x431c00 区间地址。
- 严格 E8 rel32 口径，目标 0x47ae10 的调用点数：**7**

### 4.1 全量调用点前 0x40 内 ecx/栈参数准备（逐 VA）

| caller | 关键准备指令（tag: VA hex mnemonic ops） |
|---|---|
| 0x473a1f | [PUSH] `004739f0  56                 push    esi`<br>[ECX] `004739f1  8bf1               mov     esi, ecx`<br>[PUSH] `004739f8  6a00               push    0x0`<br>[PUSH] `004739fa  6a00               push    0x0`<br>[ECX] `004739fc  8d4e58             lea     ecx, [esi0x58]`<br>[ECX] `00473a08  8bce               mov     ecx, esi`<br>[PUSH] `00473a0a  50                 push    eax` |
| 0x473a6b | [PUSH] `00473a30  56                 push    esi`<br>[ECX] `00473a31  8bf1               mov     esi, ecx`<br>[PUSH] `00473a38  6a00               push    0x0`<br>[PUSH] `00473a3a  6a00               push    0x0`<br>[ECX] `00473a3c  8d4e58             lea     ecx, [esi0x58]`<br>[ECX] `00473a44  8b4c2408           mov     ecx, [esp0x8]`<br>[PUSH] `00473a61  50                 push    eax`<br>[ECX] `00473a62  8bce               mov     ecx, esi` |
| 0x473eb9 | [PUSH] `00473e79  52                 push    edx`<br>[ECX] `00473e8c  8d4c2410           lea     ecx, [esp0x10]`<br>[PUSH] `00473e98  57                 push    edi`<br>[PUSH] `00473e99  57                 push    edi`<br>[ECX] `00473e9a  8d4c2470           lea     ecx, [esp0x70]`<br>[PUSH] `00473ea8  56                 push    esi`<br>[ECX] `00473ea9  8d4c2414           lea     ecx, [esp0x14]`<br>[STORE[esp]] `00473ead  897c2478           mov     [esp0x78], edi`<br>[STORE[esp]] `00473eb1  895c2414           mov     [esp0x14], ebx`<br>[STORE[esp]] `00473eb5  897c247c           mov     [esp0x7c], edi` |
| 0x473f71 | [ECX] `00473f31  8bc8               mov     ecx, eax`<br>[ECX] `00473f42  8d4c2414           lea     ecx, [esp0x14]`<br>[PUSH] `00473f4e  57                 push    edi`<br>[PUSH] `00473f4f  57                 push    edi`<br>[ECX] `00473f50  8d4c2474           lea     ecx, [esp0x74]`<br>[PUSH] `00473f59  56                 push    esi`<br>[ECX] `00473f5a  8d4c2418           lea     ecx, [esp0x18]`<br>[STORE[esp]] `00473f5e  897c247c           mov     [esp0x7c], edi`<br>[STORE[esp]] `00473f62  c7442418b0167e00   mov     [esp0x18], 0x7e16b0`<br>[STORE[esp]] `00473f6a  89bc2480000000     mov     [esp0x80], edi` |
| 0x473fcc | [STORE[esp]] `00473f90  897c2478           mov     [esp0x78], edi`<br>[ECX] `00473f99  8d4c2414           lea     ecx, [esp0x14]`<br>[STORE[esp]] `00473f9d  c744241468167e00   mov     [esp0x14], 0x7e1668`<br>[PUSH] `00473fcb  50                 push    eax` |
| 0x47a9e9 | [PUSH] `0047a9d0  56                 push    esi`<br>[ECX] `0047a9d1  8bf1               mov     esi, ecx`<br>[ECX] `0047a9dc  8bce               mov     ecx, esi`<br>[PUSH] `0047a9de  50                 push    eax` |
| 0x47aa1e | [PUSH] `0047a9de  50                 push    eax`<br>[PUSH] `0047aa00  56                 push    esi`<br>[ECX] `0047aa01  8bf1               mov     esi, ecx`<br>[ECX] `0047aa08  8b4c2408           mov     ecx, [esp0x8]`<br>[PUSH] `0047aa1b  50                 push    eax`<br>[ECX] `0047aa1c  8bce               mov     ecx, esi` |

### 4.2 特别列出 0x47a9e9 / 0x47aa1e

- 0x47a9e9：命中调用点
```text
[PUSH] 0047a9d0  56                 push    esi
[ECX] 0047a9d1  8bf1               mov     esi, ecx
[ECX] 0047a9dc  8bce               mov     ecx, esi
[PUSH] 0047a9de  50                 push    eax
```
- 0x47aa1e：命中调用点
```text
[PUSH] 0047a9de  50                 push    eax
[PUSH] 0047aa00  56                 push    esi
[ECX] 0047aa01  8bf1               mov     esi, ecx
[ECX] 0047aa08  8b4c2408           mov     ecx, [esp0x8]
[PUSH] 0047aa1b  50                 push    eax
[ECX] 0047aa1c  8bce               mov     ecx, esi
```

## 5. 结论表（H1/H2/H3，弱判定，不强闭）

| 站点 def | 主型（前向 0x200 首定义） | 假设支持 | 说明 |
|---|---|---|---|
| 0x431a32 | call 改写 ecx（不可判） | H3 | 见 §3 链条；不升格为命名符号 |
| 0x431b20 | xor ecx（算术改写） | H3 | 见 §3 链条；不升格为命名符号 |
| 0x431b82 | call 改写 ecx（不可判） | H3 | 见 §3 链条；不升格为命名符号 |
| 0x432612 | call 改写 ecx（不可判） | H3 | 见 §3 链条；不升格为命名符号 |

**聚合计数（按主型归一）：**

- call 改写 ecx：3
- xor ecx：1

**假设计数：** H1=0, H2=0, H3=4（逐站点，弱判定；未强闭）

### 仍缺证据

- 四个 `mov dst,ecx` 处 ecx 是否同一 this/对象族：前向 0x200 仅给出定义型，未做跨函数数据流与对象身份归并，不能强闭 H1。
- `mov ecx,[reg+disp]` 仅追一层基址，基址的上游来源未递归到底。
- `call` 视为 ecx 不可判，未分析被调用函数实际是否保留/改写 ecx，也未升格任何函数指针或类名。
- `0x47ae10` 调用前 0x40 的 push/mov [esp] 仅作准备摘要，未证明该调用属于同一构造族。
- 0x47a9e9/0x47aa1e 是否属于该族需结合更上游调用图，本轮不强判。
- 调度卡描述『0x431b20 处 mov eax,ecx 后 call 0x47ae10』与实测不符：0x431b20 起 24B 无 call，0x431b20 前后 0x100 内首个 call 为 0x431b99→0x7c8b3d；0x431b80 的 251 个调用者中无 0x431b00..0x431c00 区间。此处为卡面描述偏差，未据此改写数据。
- 逐站点『主型』按调度卡字面（自 mov dst,ecx 起向前 0x200 逐条 ecx 定义链的首个非平凡定义/改写）取得；对 0x431a32/0x431b82/0x432612，起点 mov esi,ecx 的 ecx 来源本身在更上游，链条里出现的 call 是下游改写而非起点 ecx 的直接来源，故 H3=4 为弱判定而非定论。

## 6. 合规声明

- 仅静态取证；未启动 gamemd.exe；未做运行期推断；未猜测符号名/类名。
- 窗口控制：单条 16B、站点窗口 0x200B、调用者前 0x40B；.text 全段仅 bytes.find(E8)+rel32 流式扫描，未对整段开 detail=True。
- 未修改任何业务/门禁/台账/四件套文件，仅写本 EVIDENCE.md。

