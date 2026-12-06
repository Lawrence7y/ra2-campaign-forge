# S426-R426-B — 0x47ae10 / 0x47af10 对象来源 this 槽交叉表

## 0. 元信息与本轮边界

- 调度卡：`lead/next_re_20261117_r14/_cards/_cards/S426-R426-B.md`
- 家族/角色：hy4 / executor。仅 t628 静态取证；未启动 gamemd.exe；未做运行期推断；未猜测任何符号名或类名。
- 实际轮次（主会话从调度结果回填）：__TBD__
- 耗时（本脚本实测）：2.66 s
- 是否 OVERTIME（主会话回填）：__TBD__
- 目标 EXE：`ra2bench/gamemd.exe`
- sha256 期望：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 实测：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` → **PASS**
- ImageBase：`0x400000`；`.text` RVA：`0x1000`，VA：`0x401000`，SizeOfRawData：`0x3e0000`，Misc_VirtualSize：`0x3df38d`，取用长度：`0x3df38d`

### 段表（pefile 实测）

| Name | VA | VSize | RawSize | RawPtr | Characteristics |
|---|---:|---:|---:|---:|---:|
| `.text` | 0x401000 | 0x3df38d | 0x3e0000 | 0x1000 | 0x60000020 |
| `.rdata` | 0x7e1000 | 0x30074 | 0x31000 | 0x3e1000 | 0x40000040 |
| `.data` | 0x812000 | 0x367be4 | 0x6c000 | 0x412000 | 0xc0000040 |
| `.rsrc` | 0xb7a000 | 0x18128 | 0x19000 | 0x47e000 | 0x40000040 |
| `.detour` | 0xb93000 | 0x2718 | 0x3000 | 0x497000 | 0xc0000040 |

## 1. 全 .text 直接 E8 调用点（实测复核）

- 线性扫描解出指令起点的数量：`155215` 条（用于交叉校验，不作为唯一判据）。
- `0x47ae10` 原始 E8 字节扫描命中：**7** 个；线性扫描起点交叉确认：**0** 个；本地 E8 解码目标复核通过：**7** 个。
  地址：0x473a1f, 0x473a6b, 0x473eb9, 0x473f71, 0x473fcc, 0x47a9e9, 0x47aa1e
- `0x47af10` 原始 E8 字节扫描命中：**21** 个；线性扫描起点交叉确认：**0** 个；本地 E8 解码目标复核通过：**21** 个。
  地址：0x765098, 0x7650c8, 0x76517e, 0x765249, 0x765279, 0x765339, 0x765498, 0x7654c8, 0x76553e, 0x765597, 0x7655c8, 0x76957a, 0x769b3b, 0x769b5f, 0x778786, 0x778a7b, 0x779875, 0x779a85, 0x779cd5, 0x779f55, 0x77a127

### 1.1 指向 0x47ae10 的 7 个调用点（逐点）

- 地址 `0x473a1f`：字节 `e8 ec 73 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, esi`；最后写 esi = `esi, ecx`；最后写 eax = `eax, dword ptr [esp + 8]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=20，配平后 X=20；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x4739a3 push ebx -> 0x-4; 0x4739a4 push ecx -> 0x-8; 0x4739aa add esp, 8 -> 0x0; 0x4739bd pop edi -> 0x4; 0x4739be pop esi -> 0x8; 0x4739c2 pop ebx -> 0xc; 0x4739c6 pop edi -> 0x10; 0x4739c7 pop esi -> 0x14; 0x4739c8 pop ebx -> 0x18; 0x4739f0 push esi -> 0x14; 0x4739f8 push 0 -> 0x10; 0x4739fa push 0 -> 0xc; 0x473a0a push eax -> 0x8。
  - 配平净值（call 前 esp 相对窗口起点）：`8`；主 this 键类型 `S`，键 `20`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `20`**。
  - call 前最后 6 条指令：0x473a04 mov eax, dword ptr [esp + 8] | 0x473a08 mov ecx, esi | 0x473a0a push eax | 0x473a0b mov dword ptr [esi + 0x64], 0 | 0x473a12 mov dword ptr [esi], 0x7e16b0 | 0x473a18 mov dword ptr [esi + 0x68], 0
- 地址 `0x473a6b`：字节 `e8 a0 73 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, esi`；最后写 esi = `esi, ecx`；最后写 eax = `eax, esi`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=-16，配平后 X=-16；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x4739f0 push esi -> 0x-4; 0x4739f8 push 0 -> 0x-8; 0x4739fa push 0 -> 0x-c; 0x473a0a push eax -> 0x-10; 0x473a26 pop esi -> 0x-c; 0x473a30 push esi -> 0x-10; 0x473a38 push 0 -> 0x-14; 0x473a3a push 0 -> 0x-18; 0x473a61 push eax -> 0x-1c。
  - 配平净值（call 前 esp 相对窗口起点）：`-28`；主 this 键类型 `S`，键 `-16`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `-16`**。
  - call 前最后 6 条指令：0x473a4f mov dword ptr [esi], 0x7e16b0 | 0x473a55 mov dword ptr [esi + 0x68], 0 | 0x473a5c call 0x7b5440 | 0x473a61 push eax | 0x473a62 mov ecx, esi | 0x473a64 mov dword ptr [esi + 0x68], 0
- 地址 `0x473eb9`：字节 `e8 52 6f 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x14]`；最后写 esi = `esi, dword ptr [eax + 0xc]`；最后写 eax = `eax, dword ptr [esp + 0xc]`；最后写 ebx = `ebx, 0x7e16b0`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=0，配平后 X=0；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x473e3f push edx -> 0x-4; 0x473e45 pop edi -> 0x0; 0x473e46 pop esi -> 0x4; 0x473e47 pop ebx -> 0x8; 0x473e48 add esp, 0x10 -> 0x18; 0x473e50 sub esp, 0x70 -> 0x-58; 0x473e53 push ebx -> 0x-5c; 0x473e54 push esi -> 0x-60; 0x473e55 push edi -> 0x-64; 0x473e6f push edi -> 0x-68; 0x473e74 push edi -> 0x-6c; 0x473e75 push eax -> 0x-70; 0x473e98 push edi -> 0x-74; 0x473e99 push edi -> 0x-78; 0x473ea8 push esi -> 0x-7c。
  - 配平净值（call 前 esp 相对窗口起点）：`-124`；主 this 键类型 `S`，键 `0`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `0`**。
  - call 前最后 6 条指令：0x473ea3 mov ebx, 0x7e16b0 | 0x473ea8 push esi | 0x473ea9 lea ecx, [esp + 0x14] | 0x473ead mov dword ptr [esp + 0x78], edi | 0x473eb1 mov dword ptr [esp + 0x14], ebx | 0x473eb5 mov dword ptr [esp + 0x7c], edi
- 地址 `0x473f71`：字节 `e8 9a 6e 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x18]`；最后写 esi = `esi, dword ptr [eax + 0xc]`；最后写 eax = `eax, dword ptr [esp + 0x10]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=212，配平后 X=212；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x473ef1 pop ebx -> 0x4; 0x473ef2 add esp, 0x70 -> 0x74; 0x473ef6 pop edi -> 0x78; 0x473ef9 pop esi -> 0x7c; 0x473efa pop ebx -> 0x80; 0x473efb add esp, 0x70 -> 0xf0; 0x473f00 sub esp, 0x70 -> 0x80; 0x473f03 push ebx -> 0x7c; 0x473f04 push ebp -> 0x78; 0x473f09 push esi -> 0x74; 0x473f0a push edi -> 0x70; 0x473f0f push ebp -> 0x6c; 0x473f25 push edi -> 0x68; 0x473f2a push edi -> 0x64; 0x473f2b push eax -> 0x60; 0x473f4e push edi -> 0x5c; 0x473f4f push edi -> 0x58; 0x473f59 push esi -> 0x54。
  - 配平净值（call 前 esp 相对窗口起点）：`84`；主 this 键类型 `S`，键 `212`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `212`**。
  - call 前最后 6 条指令：0x473f54 call 0x43ad00 | 0x473f59 push esi | 0x473f5a lea ecx, [esp + 0x18] | 0x473f5e mov dword ptr [esp + 0x7c], edi | 0x473f62 mov dword ptr [esp + 0x18], 0x7e16b0 | 0x473f6a mov dword ptr [esp + 0x80], edi
- 地址 `0x473fcc`：字节 `e8 3f 6e 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x14]`；最后写 esi = `(无)`；最后写 eax = `eax, dword ptr [esp + 4]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=116，配平后 X=116；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x473f4e push edi -> 0x-4; 0x473f4f push edi -> 0x-8; 0x473f59 push esi -> 0x-c; 0x473f7a push ebp -> 0x-10; 0x473faa pop edi -> 0x-c; 0x473fab pop esi -> 0x-8; 0x473fae pop ebp -> 0x-4; 0x473faf pop ebx -> 0x0; 0x473fb0 add esp, 0x70 -> 0x70; 0x473fcb push eax -> 0x6c。
  - 配平净值（call 前 esp 相对窗口起点）：`108`；主 this 键类型 `S`，键 `116`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `116`**。
  - call 前最后 6 条指令：0x473fbd nop  | 0x473fbe nop  | 0x473fbf nop  | 0x473fc0 mov eax, dword ptr [esp + 4] | 0x473fc4 mov dword ptr [ecx + 0x68], 0 | 0x473fcb push eax
- 地址 `0x47a9e9`：字节 `e8 22 04 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, esi`；最后写 esi = `esi, ecx`；最后写 eax = `eax, dword ptr [esp + 8]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=28，配平后 X=28；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x47a96b push edx -> 0x-4; 0x47a970 push 0x1c -> 0x-8; 0x47a972 push eax -> 0x-c; 0x47a973 push 1 -> 0x-10; 0x47a975 push esi -> 0x-14; 0x47a98d push 0 -> 0x-18; 0x47a995 push eax -> 0x-1c; 0x47a996 push 0x81c51c -> 0x-20; 0x47a9a0 add esp, 0xc -> 0x-14; 0x47a9b7 pop edi -> 0x-10; 0x47a9b8 pop esi -> 0x-c; 0x47a9b9 pop ebp -> 0x-8; 0x47a9ba pop ebx -> 0x-4; 0x47a9bb add esp, 0x1c -> 0x18; 0x47a9d0 push esi -> 0x14; 0x47a9de push eax -> 0x10。
  - 配平净值（call 前 esp 相对窗口起点）：`16`；主 this 键类型 `S`，键 `28`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `28`**。
  - call 前最后 6 条指令：0x47a9d3 call 0x431b20 | 0x47a9d8 mov eax, dword ptr [esp + 8] | 0x47a9dc mov ecx, esi | 0x47a9de push eax | 0x47a9df mov byte ptr [esi + 0x54], 0 | 0x47a9e3 mov dword ptr [esi], 0x7e1668
- 地址 `0x47aa1e`：字节 `e8 ed 03 00 00`；`call 0x47ae10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, esi`；最后写 esi = `esi, ecx`；最后写 eax = `eax, esi`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=44，配平后 X=44；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x47a9b7 pop edi -> 0x4; 0x47a9b8 pop esi -> 0x8; 0x47a9b9 pop ebp -> 0xc; 0x47a9ba pop ebx -> 0x10; 0x47a9bb add esp, 0x1c -> 0x2c; 0x47a9d0 push esi -> 0x28; 0x47a9de push eax -> 0x24; 0x47a9f0 pop esi -> 0x28; 0x47aa00 push esi -> 0x24; 0x47aa1b push eax -> 0x20。
  - 配平净值（call 前 esp 相对窗口起点）：`32`；主 this 键类型 `S`，键 `44`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `44`**。
  - call 前最后 6 条指令：0x47aa08 mov ecx, dword ptr [esp + 8] | 0x47aa0c mov byte ptr [esi + 0x54], 0 | 0x47aa10 mov dword ptr [esi], 0x7e1668 | 0x47aa16 call 0x7b5440 | 0x47aa1b push eax | 0x47aa1c mov ecx, esi

### 1.2 指向 0x47af10 的 21 个调用点（逐点）

- 地址 `0x765098`：字节 `e8 73 5e d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x60]`；最后写 esi = `(无)`；最后写 eax = `eax, [esp + 0x34]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=88，配平后 X=88；另见 `[ebp+D]` 集合=0x-76d7dbb4。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x765031 pop esp -> 0x4; 0x76504e push eax -> 0x0; 0x76508d push 1 -> 0x-4; 0x76508f push 0x8481f0 -> 0x-8。
  - 配平净值（call 前 esp 相对窗口起点）：`-8`；主 this 键类型 `S`，键 `88`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `88`**。
  - call 前最后 6 条指令：0x76507c mov dword ptr [esp + 0x54], ebx | 0x765080 mov dword ptr [esp + 0x18], 0x7ea5f4 | 0x765088 call 0x47aa30 | 0x76508d push 1 | 0x76508f push 0x8481f0 | 0x765094 lea ecx, [esp + 0x60]
- 地址 `0x7650c8`：字节 `e8 43 5e d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x60]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=72，配平后 X=72；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x76504e push eax -> 0x-4; 0x76508d push 1 -> 0x-8; 0x76508f push 0x8481f0 -> 0x-c; 0x76509d push ebx -> 0x-10; 0x7650bd push 1 -> 0x-14; 0x7650bf push 0x8481f0 -> 0x-18。
  - 配平净值（call 前 esp 相对窗口起点）：`-24`；主 this 键类型 `S`，键 `72`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `72`**。
  - call 前最后 6 条指令：0x7650af call 0x65d150 | 0x7650b4 lea ecx, [esp + 0x58] | 0x7650b8 call 0x4325c0 | 0x7650bd push 1 | 0x7650bf push 0x8481f0 | 0x7650c4 lea ecx, [esp + 0x60]
- 地址 `0x76517e`：字节 `e8 8d 5d d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0xb8]`；最后写 esi = `(无)`；最后写 eax = `eax, [esp + 0x18]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=124，配平后 X=124；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x7650fe push esp -> 0x-4; 0x765101 push eax -> 0x-8; 0x765102 push edx -> 0x-c; 0x765103 push 0x8481ac -> 0x-10; 0x765121 push 0x847fd0 -> 0x-14; 0x765132 push ebx -> 0x-18; 0x76513a push eax -> 0x-1c; 0x76513b push ecx -> 0x-20; 0x76513c push edi -> 0x-24; 0x765153 push ebx -> 0x-28; 0x765158 push edx -> 0x-2c; 0x765159 push eax -> 0x-30; 0x76515a push edi -> 0x-34; 0x765170 push 2 -> 0x-38; 0x765172 push 0x8481f0 -> 0x-3c。
  - 配平净值（call 前 esp 相对窗口起点）：`-60`；主 this 键类型 `S`，键 `124`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `124`**。
  - call 前最后 6 条指令：0x76515f call 0x527640 | 0x765164 lea ecx, [esp + 0xb0] | 0x76516b call 0x47aa30 | 0x765170 push 2 | 0x765172 push 0x8481f0 | 0x765177 lea ecx, [esp + 0xb8]
- 地址 `0x765249`：字节 `e8 c2 5c d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x5c]`；最后写 esi = `esi, ecx`；最后写 eax = `eax, [esp + 0x30]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=-180，配平后 X=-180；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x7651d0 sub esp, 0xf8 -> 0x-f8; 0x7651d6 push ebx -> 0x-fc; 0x7651d7 push esi -> 0x-100; 0x7651dc push edi -> 0x-104; 0x7651ff push eax -> 0x-108; 0x76523e push 1 -> 0x-10c; 0x765240 push 0x8481f0 -> 0x-110。
  - 配平净值（call 前 esp 相对窗口起点）：`-272`；主 this 键类型 `S`，键 `-180`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `-180`**。
  - call 前最后 6 条指令：0x76522d mov dword ptr [esp + 0x50], ebx | 0x765231 mov dword ptr [esp + 0x14], 0x7ea5f4 | 0x765239 call 0x47aa30 | 0x76523e push 1 | 0x765240 push 0x8481f0 | 0x765245 lea ecx, [esp + 0x5c]
- 地址 `0x765279`：字节 `e8 92 5c d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x5c]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=68，配平后 X=68；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x7651ff push eax -> 0x-4; 0x76523e push 1 -> 0x-8; 0x765240 push 0x8481f0 -> 0x-c; 0x76524e push ebx -> 0x-10; 0x76526e push 1 -> 0x-14; 0x765270 push 0x8481f0 -> 0x-18。
  - 配平净值（call 前 esp 相对窗口起点）：`-24`；主 this 键类型 `S`，键 `68`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `68`**。
  - call 前最后 6 条指令：0x765260 call 0x65d150 | 0x765265 lea ecx, [esp + 0x54] | 0x765269 call 0x4325c0 | 0x76526e push 1 | 0x765270 push 0x8481f0 | 0x765275 lea ecx, [esp + 0x5c]
- 地址 `0x765339`：字节 `e8 d2 5b d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0xb4]`；最后写 esi = `(无)`；最后写 eax = `eax, [esp + 0x10]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=140，配平后 X=140；另见 `[ebp+D]` 集合=0x5253487e。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x7652bf push edi -> 0x-4; 0x7652db push eax -> 0x-8; 0x7652e0 push eax -> 0x-c; 0x7652e1 push 0x8481ac -> 0x-10; 0x7652ff push ebx -> 0x-14; 0x765304 push ebx -> 0x-18; 0x765305 push ecx -> 0x-1c; 0x765306 push edi -> 0x-20; 0x76532b push 2 -> 0x-24; 0x76532d push 0x8481f0 -> 0x-28。
  - 配平净值（call 前 esp 相对窗口起点）：`-40`；主 this 键类型 `S`，键 `140`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `140`**。
  - call 前最后 6 条指令：0x76531d jl 0x7652d4 | 0x76531f lea ecx, [esp + 0xac] | 0x765326 call 0x47aa30 | 0x76532b push 2 | 0x76532d push 0x8481f0 | 0x765332 lea ecx, [esp + 0xb4]
- 地址 `0x765498`：字节 `e8 73 5a d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x54]`；最后写 esi = `esi, ecx`；最后写 eax = `eax, [esp + 0x28]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=64，配平后 X=64；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x76541a push esi -> 0x-4; 0x765426 push ebx -> 0x-8; 0x76544e push eax -> 0x-c; 0x76548d push 1 -> 0x-10; 0x76548f push 0x8481f0 -> 0x-14。
  - 配平净值（call 前 esp 相对窗口起点）：`-20`；主 this 键类型 `S`，键 `64`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `64`**。
  - call 前最后 6 条指令：0x76547c mov dword ptr [esp + 0x48], ebx | 0x765480 mov dword ptr [esp + 0xc], 0x7ea5f4 | 0x765488 call 0x47aa30 | 0x76548d push 1 | 0x76548f push 0x8481f0 | 0x765494 lea ecx, [esp + 0x54]
- 地址 `0x7654c8`：字节 `e8 43 5a d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x54]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=60，配平后 X=60；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x76544e push eax -> 0x-4; 0x76548d push 1 -> 0x-8; 0x76548f push 0x8481f0 -> 0x-c; 0x76549d push ebx -> 0x-10; 0x7654bd push 1 -> 0x-14; 0x7654bf push 0x8481f0 -> 0x-18。
  - 配平净值（call 前 esp 相对窗口起点）：`-24`；主 this 键类型 `S`，键 `60`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `60`**。
  - call 前最后 6 条指令：0x7654af call 0x65d150 | 0x7654b4 lea ecx, [esp + 0x4c] | 0x7654b8 call 0x4325c0 | 0x7654bd push 1 | 0x7654bf push 0x8481f0 | 0x7654c4 lea ecx, [esp + 0x54]
- 地址 `0x76553e`：字节 `e8 cd 59 d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0xac]`；最后写 esi = `(无)`；最后写 eax = `eax, [esp + 0xc]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=140，配平后 X=140；另见 `[ebp+D]` 集合=0x534c244c。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x7654d2 push ecx -> 0x-4; 0x7654f6 push 0x84819c -> 0x-8; 0x765507 push ebx -> 0x-c; 0x76550c push edx -> 0x-10; 0x765510 push eax -> 0x-14; 0x765511 push esi -> 0x-18; 0x765530 push 2 -> 0x-1c; 0x765532 push 0x8481f0 -> 0x-20。
  - 配平净值（call 前 esp 相对窗口起点）：`-32`；主 this 键类型 `S`，键 `140`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `140`**。
  - call 前最后 6 条指令：0x76551f call 0x7b46f0 | 0x765524 lea ecx, [esp + 0xa4] | 0x76552b call 0x47aa30 | 0x765530 push 2 | 0x765532 push 0x8481f0 | 0x765537 lea ecx, [esp + 0xac]
- 地址 `0x765597`：字节 `e8 74 59 d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 8]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=152，配平后 X=152；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x765530 push 2 -> 0x-4; 0x765532 push 0x8481f0 -> 0x-8; 0x76554a push ecx -> 0x-c; 0x765574 pop ebx -> 0x-8; 0x765575 pop esi -> 0x-4; 0x765576 add esp, 0xf4 -> 0xf0; 0x765580 sub esp, 0x58 -> 0x98; 0x76558c push 1 -> 0x94; 0x76558e push 0x8481f0 -> 0x90。
  - 配平净值（call 前 esp 相对窗口起点）：`144`；主 this 键类型 `S`，键 `152`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `152`**。
  - call 前最后 6 条指令：0x765580 sub esp, 0x58 | 0x765583 lea ecx, [esp] | 0x765587 call 0x47aa30 | 0x76558c push 1 | 0x76558e push 0x8481f0 | 0x765593 lea ecx, [esp + 8]
- 地址 `0x7655c8`：字节 `e8 43 59 d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 8]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=148，配平后 X=148；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x76554a push ecx -> 0x-4; 0x765574 pop ebx -> 0x0; 0x765575 pop esi -> 0x4; 0x765576 add esp, 0xf4 -> 0xf8; 0x765580 sub esp, 0x58 -> 0xa0; 0x76558c push 1 -> 0x9c; 0x76558e push 0x8481f0 -> 0x98; 0x76559c push 0 -> 0x94; 0x7655bd push 1 -> 0x90; 0x7655bf push 0x8481f0 -> 0x8c。
  - 配平净值（call 前 esp 相对窗口起点）：`140`；主 this 键类型 `S`，键 `148`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `148`**。
  - call 前最后 6 条指令：0x7655af call 0x65d150 | 0x7655b4 lea ecx, [esp] | 0x7655b8 call 0x4325c0 | 0x7655bd push 1 | 0x7655bf push 0x8481f0 | 0x7655c4 lea ecx, [esp + 8]
- 地址 `0x76957a`：字节 `e8 91 19 d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0xb8]`；最后写 esi = `esi, edx`；最后写 eax = `eax, 0xff`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=-164，配平后 X=-164；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x769501 add esp, 8 -> 0x8; 0x769516 push esi -> 0x4; 0x769534 pop esi -> 0x8; 0x76953a pop esi -> 0xc; 0x769550 sub esp, 0x158 -> 0x-14c; 0x769556 push ebx -> 0x-150; 0x769557 push ebp -> 0x-154; 0x76955c push esi -> 0x-158; 0x76955d push edi -> 0x-15c; 0x769573 push 1 -> 0x-160; 0x769575 push 0x848be4 -> 0x-164。
  - 配平净值（call 前 esp 相对窗口起点）：`-356`；主 this 键类型 `S`，键 `-164`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `-164`**。
  - call 前最后 6 条指令：0x76955e mov esi, edx | 0x769560 lea ecx, [esp + 0xb8] | 0x769567 call 0x47aa30 | 0x76956c lea ecx, [esp + 0xb8] | 0x769573 push 1 | 0x769575 push 0x848be4
- 地址 `0x769b3b`：字节 `e8 d0 13 d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0xc0]`；最后写 esi = `(无)`；最后写 eax = `eax, dword ptr [esp + 0x3c]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=160，配平后 X=160；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x769abc push eax -> 0x-4; 0x769ac1 push ecx -> 0x-8; 0x769ac2 push edx -> 0x-c; 0x769ac3 push 0x848bdc -> 0x-10; 0x769adc push eax -> 0x-14; 0x769ae1 push eax -> 0x-18; 0x769b2d push 2 -> 0x-1c; 0x769b2f push 0x848be4 -> 0x-20。
  - 配平净值（call 前 esp 相对窗口起点）：`-32`；主 this 键类型 `S`，键 `160`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `160`**。
  - call 前最后 6 条指令：0x769b22 call dword ptr [eax + 4] | 0x769b25 test al, al | 0x769b27 jne 0x769a62 | 0x769b2d push 2 | 0x769b2f push 0x848be4 | 0x769b34 lea ecx, [esp + 0xc0]
- 地址 `0x769b5f`：字节 `e8 ac 13 d1 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0xb8]`；最后写 esi = `(无)`；最后写 eax = `eax, dword ptr [esp + 0x3c]`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=168，配平后 X=168；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x769ae1 push eax -> 0x-4; 0x769b2d push 2 -> 0x-8; 0x769b2f push 0x848be4 -> 0x-c; 0x769b47 push ecx -> 0x-10; 0x769b58 push 2 -> 0x-14; 0x769b5a push 0x848bc4 -> 0x-18。
  - 配平净值（call 前 esp 相对窗口起点）：`-24`；主 this 键类型 `S`，键 `168`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `168`**。
  - call 前最后 6 条指令：0x769b47 push ecx | 0x769b48 lea ecx, [esp + 0x7c] | 0x769b4c call 0x526420 | 0x769b51 lea ecx, [esp + 0xb8] | 0x769b58 push 2 | 0x769b5a push 0x848bc4
- 地址 `0x778786`：字节 `e8 85 27 d0 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x68]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=-96，配平后 X=-96；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x778710 sub esp, 0xb0 -> 0x-b0; 0x778716 push ebx -> 0x-b4; 0x778717 push ebp -> 0x-b8; 0x77871c push esi -> 0x-bc; 0x77871d push edi -> 0x-c0; 0x778751 push 0x849f8c -> 0x-c4; 0x77875f push ebx -> 0x-c8; 0x77877f push 1 -> 0x-cc; 0x778781 push 0x849f8c -> 0x-d0。
  - 配平净值（call 前 esp 相对窗口起点）：`-208`；主 this 键类型 `S`，键 `-96`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `-96`**。
  - call 前最后 6 条指令：0x77876d call 0x65d150 | 0x778772 lea ecx, [esp + 0x68] | 0x778776 call 0x4325c0 | 0x77877b lea ecx, [esp + 0x68] | 0x77877f push 1 | 0x778781 push 0x849f8c
- 地址 `0x778a7b`：字节 `e8 90 24 d0 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x84]`；最后写 esi = `esi, ecx`；最后写 eax = `eax, edi`；最后写 ebx = `ebx, edx`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=96，配平后 X=96；另见 `[ebp+D]` 集合=0x-17ebdbb4。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x778a12 pop edi -> 0x4; 0x778a13 pop esi -> 0x8; 0x778a14 pop ebp -> 0xc; 0x778a15 pop ebx -> 0x10; 0x778a16 add esp, 0xb0 -> 0xc0; 0x778a20 sub esp, 0xd0 -> 0x-10; 0x778a26 push ebx -> 0x-14; 0x778a27 push esi -> 0x-18; 0x778a2a push edi -> 0x-1c; 0x778a2d push 0x849f8c -> 0x-20; 0x778a4b push edi -> 0x-24; 0x778a74 push 1 -> 0x-28; 0x778a76 push 0x849f8c -> 0x-2c。
  - 配平净值（call 前 esp 相对窗口起点）：`-44`；主 this 键类型 `S`，键 `96`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `96`**。
  - call 前最后 6 条指令：0x778a5c call 0x65d150 | 0x778a61 lea ecx, [esp + 0x84] | 0x778a68 call 0x4325c0 | 0x778a6d lea ecx, [esp + 0x84] | 0x778a74 push 1 | 0x778a76 push 0x849f8c
- 地址 `0x779875`：字节 `e8 96 16 d0 ff`；`call 0x47af10`；对齐方式 shift=1（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x48]`；最后写 esi = `esi, ecx`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=56，配平后 X=56；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x7797f6 push 0x84a11c -> 0x-4; 0x77981e pop ebx -> 0x0; 0x77981f add esp, 0x98 -> 0x98; 0x779830 sub esp, 0x98 -> 0x0; 0x779836 push ebx -> 0x-4; 0x779837 push esi -> 0x-8; 0x77983a push 0x849f8c -> 0x-c; 0x77984e push ebx -> 0x-10; 0x77986e push 1 -> 0x-14; 0x779870 push 0x849f8c -> 0x-18。
  - 配平净值（call 前 esp 相对窗口起点）：`-24`；主 this 键类型 `S`，键 `56`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `56`**。
  - call 前最后 6 条指令：0x77985c call 0x65d150 | 0x779861 lea ecx, [esp + 0x48] | 0x779865 call 0x4325c0 | 0x77986a lea ecx, [esp + 0x48] | 0x77986e push 1 | 0x779870 push 0x849f8c
- 地址 `0x779a85`：字节 `e8 86 14 d0 ff`；`call 0x47af10`；对齐方式 shift=1（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x48]`；最后写 esi = `esi, ecx`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=56，配平后 X=56；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x779a06 push 0x84a11c -> 0x-4; 0x779a2e pop ebx -> 0x0; 0x779a2f add esp, 0x98 -> 0x98; 0x779a40 sub esp, 0x98 -> 0x0; 0x779a46 push ebx -> 0x-4; 0x779a47 push esi -> 0x-8; 0x779a4a push 0x849f8c -> 0x-c; 0x779a5e push ebx -> 0x-10; 0x779a7e push 1 -> 0x-14; 0x779a80 push 0x849f8c -> 0x-18。
  - 配平净值（call 前 esp 相对窗口起点）：`-24`；主 this 键类型 `S`，键 `56`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `56`**。
  - call 前最后 6 条指令：0x779a6c call 0x65d150 | 0x779a71 lea ecx, [esp + 0x48] | 0x779a75 call 0x4325c0 | 0x779a7a lea ecx, [esp + 0x48] | 0x779a7e push 1 | 0x779a80 push 0x849f8c
- 地址 `0x779cd5`：字节 `e8 36 12 d0 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x50]`；最后写 esi = `esi, ecx`；最后写 eax = `eax, esi`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=72，配平后 X=72；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x779c5a push eax -> 0x-4; 0x779c85 pop esi -> 0x0; 0x779c86 pop ebx -> 0x4; 0x779c87 add esp, 0xa4 -> 0xa8; 0x779c90 sub esp, 0xa0 -> 0x8; 0x779c96 push ebx -> 0x4; 0x779c97 push esi -> 0x0; 0x779c9a push 0x849f8c -> 0x-4; 0x779cae push ebx -> 0x-8; 0x779cce push 1 -> 0x-c; 0x779cd0 push 0x849f8c -> 0x-10。
  - 配平净值（call 前 esp 相对窗口起点）：`-16`；主 this 键类型 `S`，键 `72`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `72`**。
  - call 前最后 6 条指令：0x779cbc call 0x65d150 | 0x779cc1 lea ecx, [esp + 0x50] | 0x779cc5 call 0x4325c0 | 0x779cca lea ecx, [esp + 0x50] | 0x779cce push 1 | 0x779cd0 push 0x849f8c
- 地址 `0x779f55`：字节 `e8 b6 0f d0 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x50]`；最后写 esi = `esi, ecx`；最后写 eax = `eax, esi`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=72，配平后 X=72；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x779eda push eax -> 0x-4; 0x779f05 pop esi -> 0x0; 0x779f06 pop ebx -> 0x4; 0x779f07 add esp, 0xa4 -> 0xa8; 0x779f10 sub esp, 0xa0 -> 0x8; 0x779f16 push ebx -> 0x4; 0x779f17 push esi -> 0x0; 0x779f1a push 0x849f8c -> 0x-4; 0x779f2e push ebx -> 0x-8; 0x779f4e push 1 -> 0x-c; 0x779f50 push 0x849f8c -> 0x-10。
  - 配平净值（call 前 esp 相对窗口起点）：`-16`；主 this 键类型 `S`，键 `72`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `72`**。
  - call 前最后 6 条指令：0x779f3c call 0x65d150 | 0x779f41 lea ecx, [esp + 0x50] | 0x779f45 call 0x4325c0 | 0x779f4a lea ecx, [esp + 0x50] | 0x779f4e push 1 | 0x779f50 push 0x849f8c
- 地址 `0x77a127`：字节 `e8 e4 0d d0 ff`；`call 0x47af10`；对齐方式 shift=0（命中精确指令起点）。
  - this 来源表达式：最后写 ecx = `ecx, [esp + 0x64]`；最后写 esi = `(无)`；最后写 eax = `(无)`；最后写 ebx = `(无)`。
  - 栈槽偏移：最近 `[esp+X]` 原始 disp=80，配平后 X=80；另见 `[ebp+D]` 集合=(无)。
  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：0x77a0ae push edi -> 0x-4; 0x77a0c1 pop edi -> 0x0; 0x77a0c4 push 0xb73590 -> 0x-4; 0x77a0ee push 0x849f8c -> 0x-8; 0x77a0fc push ebx -> 0x-c; 0x77a11c push 1 -> 0x-10; 0x77a11e push 0x849f8c -> 0x-14。
  - 配平净值（call 前 esp 相对窗口起点）：`-20`；主 this 键类型 `S`，键 `80`；**有效 this 键（卡定 ecx/[esp+X]）类型 `S`，键 `80`**。
  - call 前最后 6 条指令：0x77a10e call 0x65d150 | 0x77a113 lea ecx, [esp + 0x5c] | 0x77a117 call 0x4325c0 | 0x77a11c push 1 | 0x77a11e push 0x849f8c | 0x77a123 lea ecx, [esp + 0x64]

## 2. 函数体逐指令反汇编（detail=True，仅命中地址）

### 0x47ae10：从 0x47ae10 线性反汇编至首条 ret

```asm
0x47ae10: 8b 44 24 04              mov    eax, dword ptr [esp + 4]
0x47ae14: 81 ec 04 01 00 00        sub    esp, 0x104
0x47ae1a: 53                       push   ebx
0x47ae1b: 55                       push   ebp
0x47ae1c: 56                       push   esi
0x47ae1d: 57                       push   edi
0x47ae1e: 8b d9                    mov    ebx, ecx
0x47ae20: 50                       push   eax
0x47ae21: e8 5a 70 fb ff           call   0x431e80
0x47ae26: 8a 43 54                 mov    al, byte ptr [ebx + 0x54]
0x47ae29: 84 c0                    test   al, al
0x47ae2b: 0f 85 bf 00 00 00        jne    0x47aef0
0x47ae31: a1 10 e4 89 00           mov    eax, dword ptr [0x89e410]
0x47ae36: 85 c0                    test   eax, eax
0x47ae38: 0f 84 b2 00 00 00        je     0x47aef0
0x47ae3e: 6a 00                    push   0
0x47ae40: 8b cb                    mov    ecx, ebx
0x47ae42: e8 c9 70 fb ff           call   0x431f10
0x47ae47: 84 c0                    test   al, al
0x47ae49: 0f 85 a1 00 00 00        jne    0x47aef0
0x47ae4f: 8b 2d 10 e4 89 00        mov    ebp, dword ptr [0x89e410]
0x47ae55: 85 ed                    test   ebp, ebp
0x47ae57: 74 74                    je     0x47aecd
0x47ae59: 8b 7d 04                 mov    edi, dword ptr [ebp + 4]
0x47ae5c: 83 c9 ff                 or     ecx, 0xffffffff
0x47ae5f: 33 c0                    xor    eax, eax
0x47ae61: 8d 54 24 10              lea    edx, [esp + 0x10]
0x47ae65: f2 ae                    repne scasb al, byte ptr es:[edi]
0x47ae67: f7 d1                    not    ecx
0x47ae69: 2b f9                    sub    edi, ecx
0x47ae6b: 8b c1                    mov    eax, ecx
0x47ae6d: 8b f7                    mov    esi, edi
0x47ae6f: 8b fa                    mov    edi, edx
0x47ae71: 8d 54 24 10              lea    edx, [esp + 0x10]
0x47ae75: c1 e9 02                 shr    ecx, 2
0x47ae78: f3 a5                    rep movsd dword ptr es:[edi], dword ptr [esi]
0x47ae7a: 8b c8                    mov    ecx, eax
0x47ae7c: 33 c0                    xor    eax, eax
0x47ae7e: 83 e1 03                 and    ecx, 3
0x47ae81: f3 a4                    rep movsb byte ptr es:[edi], byte ptr [esi]
0x47ae83: 8b bc 24 18 01 00 00     mov    edi, dword ptr [esp + 0x118]
0x47ae8a: 83 c9 ff                 or     ecx, 0xffffffff
0x47ae8d: f2 ae                    repne scasb al, byte ptr es:[edi]
0x47ae8f: f7 d1                    not    ecx
0x47ae91: 2b f9                    sub    edi, ecx
0x47ae93: 8b f7                    mov    esi, edi
0x47ae95: 8b fa                    mov    edi, edx
0x47ae97: 8b d1                    mov    edx, ecx
0x47ae99: 83 c9 ff                 or     ecx, 0xffffffff
0x47ae9c: f2 ae                    repne scasb al, byte ptr es:[edi]
0x47ae9e: 8b ca                    mov    ecx, edx
0x47aea0: 4f                       dec    edi
0x47aea1: c1 e9 02                 shr    ecx, 2
0x47aea4: f3 a5                    rep movsd dword ptr es:[edi], dword ptr [esi]
0x47aea6: 8b ca                    mov    ecx, edx
0x47aea8: 8d 44 24 10              lea    eax, [esp + 0x10]
0x47aeac: 83 e1 03                 and    ecx, 3
0x47aeaf: 50                       push   eax
0x47aeb0: f3 a4                    rep movsb byte ptr es:[edi], byte ptr [esi]
0x47aeb2: 8b cb                    mov    ecx, ebx
0x47aeb4: e8 c7 6f fb ff           call   0x431e80
0x47aeb9: 6a 00                    push   0
0x47aebb: 8b cb                    mov    ecx, ebx
0x47aebd: e8 4e 70 fb ff           call   0x431f10
0x47aec2: 84 c0                    test   al, al
0x47aec4: 75 16                    jne    0x47aedc
0x47aec6: 8b 6d 00                 mov    ebp, dword ptr [ebp]
0x47aec9: 85 ed                    test   ebp, ebp
0x47aecb: 75 8c                    jne    0x47ae59
0x47aecd: 8b 84 24 18 01 00 00     mov    eax, dword ptr [esp + 0x118]
0x47aed4: 8b cb                    mov    ecx, ebx
0x47aed6: 50                       push   eax
0x47aed7: e8 a4 6f fb ff           call   0x431e80
0x47aedc: 8b 13                    mov    edx, dword ptr [ebx]
0x47aede: 8b cb                    mov    ecx, ebx
0x47aee0: ff 52 04                 call   dword ptr [edx + 4]
0x47aee3: 5f                       pop    edi
0x47aee4: 5e                       pop    esi
0x47aee5: 5d                       pop    ebp
0x47aee6: 5b                       pop    ebx
0x47aee7: 81 c4 04 01 00 00        add    esp, 0x104
0x47aeed: c2 04 00                 ret    4
```

- 指令条数：**82**；末条 `0x47aeed: ret 4`。
- 写偏移集合 `[ecx+disp]/[esi+disp]/[eax+disp]`（基址, disp, 指令地址, 助记符, 操作数）：
  - (空)
- 完整内存基址/位移视图（所有 `[reg+disp]` 访问，含 `ebx`=0x47ae10 的 this 载体、`edx`=vptr 载入；不作类名/符号推断）：
  - `esp +4 (0x4)` @ 0x47ae10  mov eax, dword ptr [esp + 4]
  - `ebx +84 (0x54)` @ 0x47ae26  mov al, byte ptr [ebx + 0x54]
  - `ebp +4 (0x4)` @ 0x47ae59  mov edi, dword ptr [ebp + 4]
  - `esp +16 (0x10)` @ 0x47ae61  lea edx, [esp + 0x10]
  - `edi +0 (0x0)` @ 0x47ae65  repne scasb al, byte ptr es:[edi]
  - `esp +16 (0x10)` @ 0x47ae71  lea edx, [esp + 0x10]
  - `edi +0 (0x0)` @ 0x47ae78  rep movsd dword ptr es:[edi], dword ptr [esi]
  - `esi +0 (0x0)` @ 0x47ae78  rep movsd dword ptr es:[edi], dword ptr [esi]
  - `edi +0 (0x0)` @ 0x47ae81  rep movsb byte ptr es:[edi], byte ptr [esi]
  - `esi +0 (0x0)` @ 0x47ae81  rep movsb byte ptr es:[edi], byte ptr [esi]
  - `esp +280 (0x118)` @ 0x47ae83  mov edi, dword ptr [esp + 0x118]
  - `edi +0 (0x0)` @ 0x47ae8d  repne scasb al, byte ptr es:[edi]
  - `edi +0 (0x0)` @ 0x47ae9c  repne scasb al, byte ptr es:[edi]
  - `edi +0 (0x0)` @ 0x47aea4  rep movsd dword ptr es:[edi], dword ptr [esi]
  - `esi +0 (0x0)` @ 0x47aea4  rep movsd dword ptr es:[edi], dword ptr [esi]
  - `esp +16 (0x10)` @ 0x47aea8  lea eax, [esp + 0x10]
  - `edi +0 (0x0)` @ 0x47aeb0  rep movsb byte ptr es:[edi], byte ptr [esi]
  - `esi +0 (0x0)` @ 0x47aeb0  rep movsb byte ptr es:[edi], byte ptr [esi]
  - `ebp +0 (0x0)` @ 0x47aec6  mov ebp, dword ptr [ebp]
  - `esp +280 (0x118)` @ 0x47aecd  mov eax, dword ptr [esp + 0x118]
  - `ebx +0 (0x0)` @ 0x47aedc  mov edx, dword ptr [ebx]
  - `edx +4 (0x4)` @ 0x47aee0  call dword ptr [edx + 4]
- 所有 E8 / FF call：
  - @ 0x47ae21  字节 `e8 5a 70 fb ff`  call 0x431e80
  - @ 0x47ae42  字节 `e8 c9 70 fb ff`  call 0x431f10
  - @ 0x47aeb4  字节 `e8 c7 6f fb ff`  call 0x431e80
  - @ 0x47aebd  字节 `e8 4e 70 fb ff`  call 0x431f10
  - @ 0x47aed7  字节 `e8 a4 6f fb ff`  call 0x431e80
  - @ 0x47aee0  字节 `ff 52 04`  call dword ptr [edx + 4]
- 间接 call（内存操作数）所读偏移：
  - 基址 `edx`，读 disp `0x4`，@ 0x47aee0，字节 `ff 52 04`，call dword ptr [edx + 4]

### 0x47af10：从 0x47af10 线性反汇编至首条 ret

```asm
0x47af10: 53                       push   ebx
0x47af11: 56                       push   esi
0x47af12: 57                       push   edi
0x47af13: 8b f1                    mov    esi, ecx
0x47af15: e8 a6 76 fb ff           call   0x4325c0
0x47af1a: 8b 5c 24 10              mov    ebx, dword ptr [esp + 0x10]
0x47af1e: 85 db                    test   ebx, ebx
0x47af20: 75 0b                    jne    0x47af2d
0x47af22: 8b 06                    mov    eax, dword ptr [esi]
0x47af24: 53                       push   ebx
0x47af25: 53                       push   ebx
0x47af26: 6a 02                    push   2
0x47af28: 8b ce                    mov    ecx, esi
0x47af2a: ff 50 40                 call   dword ptr [eax + 0x40]
0x47af2d: 8a 46 54                 mov    al, byte ptr [esi + 0x54]
0x47af30: 8b 7c 24 14              mov    edi, dword ptr [esp + 0x14]
0x47af34: 84 c0                    test   al, al
0x47af36: 75 1b                    jne    0x47af53
0x47af38: 83 ff 02                 cmp    edi, 2
0x47af3b: 74 16                    je     0x47af53
0x47af3d: 8b 16                    mov    edx, dword ptr [esi]
0x47af3f: 53                       push   ebx
0x47af40: 8b ce                    mov    ecx, esi
0x47af42: ff 52 08                 call   dword ptr [edx + 8]
0x47af45: 57                       push   edi
0x47af46: 8b ce                    mov    ecx, esi
0x47af48: e8 23 70 fb ff           call   0x431f70
0x47af4d: 5f                       pop    edi
0x47af4e: 5e                       pop    esi
0x47af4f: 5b                       pop    ebx
0x47af50: c2 08 00                 ret    8
```

- 指令条数：**31**；末条 `0x47af50: ret 8`。
- 写偏移集合 `[ecx+disp]/[esi+disp]/[eax+disp]`（基址, disp, 指令地址, 助记符, 操作数）：
  - (空)
- 完整内存基址/位移视图（所有 `[reg+disp]` 访问，含 `ebx`=0x47ae10 的 this 载体、`edx`=vptr 载入；不作类名/符号推断）：
  - `esp +16 (0x10)` @ 0x47af1a  mov ebx, dword ptr [esp + 0x10]
  - `esi +0 (0x0)` @ 0x47af22  mov eax, dword ptr [esi]
  - `eax +64 (0x40)` @ 0x47af2a  call dword ptr [eax + 0x40]
  - `esi +84 (0x54)` @ 0x47af2d  mov al, byte ptr [esi + 0x54]
  - `esp +20 (0x14)` @ 0x47af30  mov edi, dword ptr [esp + 0x14]
  - `esi +0 (0x0)` @ 0x47af3d  mov edx, dword ptr [esi]
  - `edx +8 (0x8)` @ 0x47af42  call dword ptr [edx + 8]
- 所有 E8 / FF call：
  - @ 0x47af15  字节 `e8 a6 76 fb ff`  call 0x4325c0
  - @ 0x47af2a  字节 `ff 50 40`  call dword ptr [eax + 0x40]
  - @ 0x47af42  字节 `ff 52 08`  call dword ptr [edx + 8]
  - @ 0x47af48  字节 `e8 23 70 fb ff`  call 0x431f70
- 间接 call（内存操作数）所读偏移：
  - 基址 `eax`，读 disp `0x40`，@ 0x47af2a，字节 `ff 50 40`，call dword ptr [eax + 0x40]
  - 基址 `edx`，读 disp `0x8`，@ 0x47af42，字节 `ff 52 08`，call dword ptr [edx + 8]

### 2.3 指定的两组 vptr 读 + 间接 call（实测定位）

- `call [eax+0x40]` @ `0x47af2a`：字节 `ff 50 40`；`call dword ptr [eax + 0x40]`；读取基址 `eax` disp `0x40`。
- `call [edx+8]` @ `0x47af42`：字节 `ff 52 08`；`call dword ptr [edx + 8]`；读取基址 `edx` disp `0x8`。

## 3. 交叉表（7 × 21，this 槽配平后）

判据：
1. `S` = 两调用点最近 `[esp+X]` 栈槽在各自窗口内按 esp 净值配平后 `X` 相同（X = 原始 disp + 窗口内 esp 累加变化）。
2. `C` = 无共同配平栈槽时，最后写 ecx 的源表达式字符串规范化后相同。
3. `A`（仅记录，不计入）：最后写 eax 的源表达式字符串相同——eax 不是调度卡定义的 this 槽，不能作为同对象判据。
4. `.` = 以上均不同。优先级 S > C > A(仅记录) > `.`。匹配只说明槽位/来源表达式相同，**不等价于同一对象**；须再与字段偏移交集联合判断。

表头：行为 0x47ae10 调用点，列为 0x47af10 调用点。

| A\B | 0x765098 | 0x7650c8 | 0x76517e | 0x765249 | 0x765279 | 0x765339 | 0x765498 | 0x7654c8 | 0x76553e | 0x765597 | 0x7655c8 | 0x76957a | 0x769b3b | 0x769b5f | 0x778786 | 0x778a7b | 0x779875 | 0x779a85 | 0x779cd5 | 0x779f55 | 0x77a127 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0x473a1f | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |
| 0x473a6b | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |
| 0x473eb9 | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |
| 0x473f71 | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |
| 0x473fcc | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |
| 0x47a9e9 | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |
| 0x47aa1e | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . | . |

- 逐对结果统计（共 147 对）：S=0, C=0, `.`=147。另记录：eax 源表达式相同的对（**非 this 槽，不计入 H1**）=4。

- eax 源表达式相同但非 this 槽的对（仅记录，不作 H1 依据，共 4 对）：0x473a6b↔0x779cd5; 0x473a6b↔0x779f55; 0x47aa1e↔0x779cd5; 0x47aa1e↔0x779f55。

### 3.1 字段偏移集合交集

- 0x47ae10 写偏移集合（去重）：`(空)`
- 0x47af10 间接 call 读偏移集合（去重）：`0x8, 0x40`
- 交集：``；非空数量 `0`。

### 3.2 假设判定

- **H1**（同一对象链）：需要同时满足 (a) 至少一个 0x47ae10 调用点与某个 0x47af10 调用点**配平后 this 槽（ecx/[esp+X]）相同**（S 或 C），且 (b) 字段偏移交集非空。实测 (a) S 对数量=0，C 对=0（eax 源相同 4 对不计入）；(b) 交集数量=0。→ **未得到支持**。
- **H2**（不相交）：若全部 147 对均为 `.` 或字段偏移无对应则保留。实测 `.` 对=147，字段交集=0，有效 this 匹配（S+C）=0。→ **保留**。
- **H3**（字节证据不足）：本轮已取得 call 点、this 槽表达式、esp 配平与字段偏移的静态字节证据；有效 this 匹配（S+C）=0、字段偏移交集=0。→ **保留（缺乏同槽/字段联合证据）**。
- 仍缺证据：无运行期对象实例与内存快照；无法从静态字节判定两个调用点是否在同一时刻作用于同一堆对象；无法排除编译期槽位复用。

## 4. 正反控（同命令输出）

- 正控 1：`0x47a9e9` 字节 `e8 22 04 00 00`；E8 rel32=0x422，目标=`0x47ae10`（期望 0x47ae10）→ PASS。
- 正控 2：`0x47af10` 内 `call dword ptr [eax + 0x40]` @ `0x47af2a`，字节 `ff 50 40` → 读到 `[eax+0x40]`。
- 正控 3：`0x47a9e9` 是否出现在实测 7 点集合中：是。
- 反控 `0x47ae11`：字节 `44 24 04 81 ec 04 01 00 00 53 55 56`；从此地址解码首条 = 0x47ae11 inc esp | 44；而 `0x47ae10` 真实首条 = `0x47ae10 mov eax, dword ptr [esp + 4]`。两者不同 → **不作为指令起点**，仅作控制，不采信。
- 反控 `0x47af11`：字节 `56 57 8b f1 e8 a6 76 fb ff 8b 5c 24`；从此地址解码首条 = 0x47af11 push esi | 56；而 `0x47af10` 真实首条 = `0x47af10 push ebx`。两者不同 → **不作为指令起点**，仅作控制，不采信。

## 5. 结论摘要（供主会话回填）

- 0x47ae10 直接 E8 调用点实测 7 个；0x47af10 直接 E8 调用点实测 21 个。
- 0x47ae10 函数体 82 条指令至 `0x47aeed ret`；0x47af10 函数体 31 条指令至 `0x47af50 ret`。
- 匹配对 S=0 / C=0 / `.`=147；eax 源相同（不计入）=4；字段偏移交集=(空)。
- 倾向：见 §3.2；静态证据不可替代动态验证。
