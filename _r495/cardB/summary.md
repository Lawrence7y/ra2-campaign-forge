# S495-R495-B · 0x4d0956 间接 call 与 0x4d2334 跳转表静态目标核验

- 角色 general-purpose / family hy4 / 纯 t628 静态取证；未启动 gamemd.exe、未注入。
- 产物：`forensic.py`（一次性脚本）、`evidence.json`（全部明细）、`forensic_stdout.txt`（单次运行完整输出）。
- 方法：全 .text 用 64 KiB 分块 `disasm_lite`（62 块、1,150,117 地址）；`detail=True` 仅用于 3 个单地址窗口、FF 命中补漏及 E8 逐命中校验。E8 rel32 另用全段 raw 字节枚举独立复算（两套口径均留档）。
- 判别结论：**H3_MIXED** — 跳转表 0x4d19bd/0x4d2334 静态可枚举（H1），间接 call 0x4d0956 运行期填充（H2）；二者均不指向 0x4d2db0 / 0x7e8bc0 表内函数。

## 1. PE 身份与站点锚点

`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，size 4,825,360，ImageBase 0x400000，entry RVA 0x3cd80f。节表：.text 0x401000/rw 0x3e0000 (0x60000020)，.rdata 0x7e1000/rw 0x31000 (0x40000040)，.data 0x812000/rw 0x6c000 (0xc0000040)，.rsrc 0xb7a000/rw 0x19000，.detour 0xb93000/rw 0x3000。

八个安装站点 0x4d088d / 0x4d0909 / 0x4d0a06 / 0x4d0cb2 / 0x4d0fa5 / 0x4d140e / 0x4d1663 / 0x4d255c 均通过 disp0=0x7e8b38、disp4=0x7e8b1c 字节锚点（8/8）；错锚 +1/+2、末字节 01、deadbeef 计数均为 0。

## 2. detail 窗口与间接指令解码

### 2.1 0x4d0956 — FF /2 间接 call

窗口 0x4d0930..0x4d0980（32 条指令，逐条见 evidence）。关键序列：

| 地址 | 字节 | 文本 |
|---|---|---|
| 0x4d093e | 8b 15 24 3d 8b 00 | mov edx, dword ptr [0x8b3d24] |
| 0x4d0948 | 50 | push eax |
| 0x4d0949 | a1 10 3d 8b 00 | **mov eax, dword ptr [0x8b3d10]** |
| 0x4d094e | 03 d1 | add edx, ecx |
| 0x4d0950 | b9 10 3d 8b 00 | mov ecx, 0x8b3d10 |
| 0x4d0955 | 52 | push edx |
| 0x4d0956 | ff 50 08 | **call dword ptr [eax + 8]** |
| 0x4d0959 | 84 c0 | test al, al |

FF /2 标注：字节 `ff 50 08`，ModRM=0x50（mod=1, rm=0），操作数 `dword ptr [eax+8]`，基址 eax = 全局槽 `[0x8b3d10]` 的运行时值（.data BSS 尾，文件内无值）。这是典型 C++ 虚方法槽调用，**非**指向 0x4d2db0 或 0x7e8bc0 表内函数的绝对地址。

### 2.2 0x4d19bd — FF /4 间接 jmp（跳转表）

调度卡工作项 2 写的 `0x4d2334` 在实测中是跳转表基址（且位于 .text 而非数据节），真正的 FF /4 指令在 **0x4d19bd**（R494 cardA 亦如此）。窗口 0x4d19bd±64 关键序列：

| 地址 | 字节 | 文本 |
|---|---|---|
| 0x4d19a6 | 8b 43 30 | mov eax, dword ptr [ebx + 0x30] |
| 0x4d19a9 | 83 c0 fa | add eax, -6 |
| 0x4d19ac | 83 f8 1e | cmp eax, 0x1e |
| 0x4d19af | 0f 87 5c 09 00 00 | ja 0x4d2311 |
| 0x4d19b5 | 33 c9 | xor ecx, ecx |
| 0x4d19b7 | 8a 88 48 23 4d 00 | **mov cl, byte ptr [eax + 0x4d2348]** |
| 0x4d19bd | ff 24 8d 34 23 4d 00 | **jmp dword ptr [ecx*4 + 0x4d2334]** |

FF /4 标注：字节 `ff 24 8d 34 23 4d 00`，ModRM=0x24（mod=0, rm=4, SIB），操作数 `dword ptr [ecx*4+0x4d2334]`，索引 ecx 是字节表 `[0x4d2348+eax]` 的一个字节，eax 受 `cmp eax,0x1e; ja` 约束在 0..30。

## 3. 区间 FF /2 与 FF /4 清单

lite 线性扫描会漏掉部分 FF 指令（与 R494 cardB 的 E8 漏检同因）；本轮对 FF 增加 raw 字节枚举 + 逐命中 detail 校验的补漏口径。

- 区间 [1] 0x4d08b0..0x4d097f：FF /2 = 1 个（0x4d0956 `ff 50 08`），FF /4 = 0。
- 区间 [6] 0x4d164f..0x4d2520：FF /2 = 10 个（0x4d1688, 0x4d1b28, 0x4d1c7d, 0x4d2059, 0x4d2275, 0x4d23ae, 0x4d23ca, 0x4d23df, 0x4d24cf, 0x4d24ef）；FF /4 = 2 个 —— 0x4d19bd（跳转表）与 0x4d1c04 `ff a0 f1 2c 82 00` → `jmp dword ptr [eax+0x822cf1]`（lite 漏检、raw 补漏新发现，非跳转表）。
- 全部 FF /2 操作数均为 `[reg + disp]` 形式的内存操作数，ModRM 均非绝对寻址；无一个 ModRM 含指向数据节函数指针表的绝对地址。

## 4. E8 rel32 交叉引用与正负控

- 全 .text 62 块；raw E8 rel32 命中 81,715 个，逐命中 detail 校验 good=81,715 / bad=0；lite 口径 55,424 个（两套口径均留档）。
- 目标入站（raw / lite）：0x4d2db0 = **5 / 2**（0x4d09e7, 0x4d0c92, 0x4d0f81, 0x4d13f1, 0x4d2547）；0x7e8bc0 = 0 / 0；0x4d2d10 / 0x4d29b0 / 0x4d2a10 / 0x4d2b20 / 0x4d2b50 / 0x4d2ba0 / 0x4d2980 全部 0 / 0；0x4d08b0 = 1 / 0；0x6c5fcc = 0 / 0。
- 正控（6/6 非零，满足 ≥5）：0x410170=48, 0x4101c0=44, 0x410320=54, 0x410380=42, 0x565730=435, 0x6d2790=58。
- 负控：错锚 0x4d2db1 / 0x4d2db2 / 0x7e8bc1 / 0x7e8bc2 与 deadbeef 的 E8 入站均为 0；站点 +1/+2/末字节01/deadbeef 锚点计数均为 0。

## 5. 数据节 dword 扫描与函数指针表

在 .rdata/.data 中扫描 0x4d2db0 与 7 个 c0 .text 目标的小端 dword：共 9 处命中，**0x4d2db0 无任何命中**；7 个目标命中均落在 0x7e8b38 / 0x7e8b1c / 0x7e8bc0 三张已知 vtable 块内。向上/向下扩展连续 .text 指针得到 9 个运行（≥4 连续 .text dword），全部归属上述已知 vtable 块；无新的、可指向这些间接边的函数指针表。

## 6. 跳转表 0x4d2334 可枚举目标集合

表基址 0x4d2334 位于 **.text**（代码内嵌表，非数据节），16 个 dword 中前 5 个为 .text 地址，后 11 个为数据/非映射值：

| 索引 | 槽 | 值 | 节 |
|---:|---|---|---|
| 0 | 0x4d2334 | 0x4d1c4a | .text |
| 1 | 0x4d2338 | 0x4d19c4 | .text |
| 2 | 0x4d233c | 0x4d2208 | .text |
| 3 | 0x4d2340 | 0x4d1ad9 | .text |
| 4 | 0x4d2344 | 0x4d2311 | .text |

索引字节表 0x4d2348（48 字节）前 31 字节只出现 {0,1,2,3,4}，与 eax ≤ 0x1e 的边界一致；因此 **可达目标集合 = 上述 5 个 .text 地址**（0x4d1c4a, 0x4d19c4, 0x4d2208, 0x4d1ad9, 0x4d2311），全部是区间 [6] 内的局部代码块，与 0x4d2db0 / 0x7e8bc0 表内 7 个目标及 39 目标并集**交集为 0**。

## 7. H1/H2/H3 判定

- **H1 静态可枚举：成立（仅对跳转表）。** 0x4d19bd 的索引取自 .text 内字节表 0x4d2348（有界 0..30，前 31 字节仅 0..4），目标取自 .text 内 dword 表 0x4d2334，可静态枚举出 5 个 .text 目标。
- **H2 运行期填充：成立（仅对 0x4d0956）。** FF /2 操作数为 `[eax+8]`，eax 来自 .data BSS 全局槽 0x8b3d10（文件内无初值），是运行时对象指针的虚方法槽；不可静态解析目标。
- **H3 混合：最终判定 `H3_MIXED`。** 两类间接边性质不同：跳转表局部可枚举、间接 call 需运行期对象身份；其余 10 个 FF /2 与 1 个 FF /4（0x4d1c04）均为 `[reg+disp]` 虚调用，缺静态证据。
- 对调度卡核心问题的回答：这些间接边**不指向** 0x4d2db0 或 0x7e8bc0 表内函数；跳转表操作数来自 `[ebx+0x30]-6` 经字节表 0x4d2348 映射，表内容落在 .text（非数据节），可达目标集合可静态枚举为 5 个局部 .text 地址。

仍缺证据：
1. 0x4d0956 处 eax 所指对象的运行期身份及其虚表内容；
2. 0x4d1c04 与 10 个 FF /2 的目标对象类型；
3. .data BSS 全局 0x8b3d10 在加载/初始化时写入的具体指针。

## 8. 自检

18/18 通过、0 失败：exe sha256/size/ImageBase 与 R493/R494 一致；8/8 站点锚点；错锚 +1/+2、末字节 01、deadbeef 全 0；62 分块；raw E8 81,715、detail bad=0；正控 6/6 非零；FF 补漏后区间 [1]=1 个 FF /2、区间 [6]=10 FF /2 + 2 FF /4；跳转表与索引字节表均完成解码。

未修改 EXE、FACT_INDEX、check_disc.py 或任何判据；未触碰 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。
