## S426-R426-C 静态取证证据

| 字段 | 值 |
| --- | --- |
| 任务编号 | S426-R426-C |
| EXE | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` |
| sha256 实测 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| sha256 期望 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| sha256 一致 | YES |
| 实际轮次 | <待主会话回填> |
| 耗时 | <待主会话回填> |
| OVERTIME | <待主会话回填> |

## 1. 实测段表（pefile）

ImageBase = 0x00400000

| Name | VA | VSize | RawPtr | RawSize | VA range |
| --- | --- | --- | --- | --- | --- |
| .text | 0x00401000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x00401000..0x007e038d |
| .rdata | 0x007e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x007e1000..0x00811074 |
| .data | 0x00812000 | 0x367be4 | 0x412000 | 0x6c000 | 0x00812000..0x00b79be4 |
| .rsrc | 0x00b7a000 | 0x18128 | 0x47e000 | 0x19000 | 0x00b7a000..0x00b92128 |
| .detour | 0x00b93000 | 0x2718 | 0x497000 | 0x3000 | 0x00b93000..0x00b95718 |

实测 .text: VA 0x00401000..0x007e038d (VSize 0x3df38d, RawSize 0x3e0000)

## 2. 0x7e1668 起连续 20 个 dword

| # | VA | 内容(hex, little-endian dword) | 段归属 | 落入 .text |
| --- | --- | --- | --- | --- |
| 0 | 0x007e1668 | 0x00401950 | .text | YES |
| 1 | 0x007e166c | 0x00401940 | .text | YES |
| 2 | 0x007e1670 | 0x0047ae10 | .text | YES |
| 3 | 0x007e1674 | 0x0065d150 | .text | YES |
| 4 | 0x007e1678 | 0x0065d190 | .text | YES |
| 5 | 0x007e167c | 0x00431f10 | .text | YES |
| 6 | 0x007e1680 | 0x00431f30 | .text | YES |
| 7 | 0x007e1684 | 0x0047aab0 | .text | YES |
| 8 | 0x007e1688 | 0x0047af10 | .text | YES |
| 9 | 0x007e168c | 0x004322a0 | .text | YES |
| 10 | 0x007e1690 | 0x004324b0 | .text | YES |
| 11 | 0x007e1694 | 0x004325a0 | .text | YES |
| 12 | 0x007e1698 | 0x00432050 | .text | YES |
| 13 | 0x007e169c | 0x004325c0 | .text | YES |
| 14 | 0x007e16a0 | 0x0065d1f0 | .text | YES |
| 15 | 0x007e16a4 | 0x0065d240 | .text | YES |
| 16 | 0x007e16a8 | 0x0065ca70 | .text | YES |
| 17 | 0x007e16ac | 0x007fa590 | .rdata | NO |
| 18 | 0x007e16b0 | 0x004019a0 | .text | YES |
| 19 | 0x007e16b4 | 0x00401940 | .text | YES |

## 3. 全 .text 线性扫描 E8 直接调用目标（无 detail）

- 扫描范围: 0x00401000..0x007e1000 (raw bytes 4063232 B)
- [capstone disasm_lite] 捕获直接 call 指令数: 6958
- [capstone disasm_lite] 去重目标地址数: 1119
- [bytes.find E8] 命中 E8 字节模式数: 68807
- [bytes.find E8] 去重目标地址数: 7279

### 3-diag. 扫描器自检（用反汇编窗口内已知 call 目标交叉验证）

| 已知目标 | capstone 命中 | bytes.find 命中 | capstone 调用点 |
| --- | --- | --- | --- |
| 0x00431e80 | NO | YES | - |
| 0x00431f10 | NO | YES | - |
| 0x004325c0 | NO | YES | - |
| 0x00431f70 | YES | YES | 0x431f66 |
| 0x0047ae10 | NO | YES | - |

- 说明: capstone 线性反汇编按指令边界解码；bytes.find 是无边界的 E8 字节模式超集（含数据误报）。二者任一命中记为『已观测 E8 模式』，并标注来源。
- **重要限制**: 自检显示 capstone 线性解码漏报窗口内已知 `call 0x431e80`（该 call 实际存在但不在 capstone 目标集），bytes.find 超集含数据误报。单一线性扫描不足以证明『已观测 E8 直接调用目标』，故继续做向下对齐扫描与重反汇编核验。

### 3-diag1b. 20 个 dword 对应 E8 模式站点全量重反汇编（就近 8 B）

| 站点 | 字节 | 反汇编 |
| --- | --- | --- |
| 0x00473a1f | e8ec7300008bc65e | call 0x47ae10 |
| 0x00473a6b | e8a07300008bc65e | call 0x47ae10 |
| 0x00473b07 | e844e5fbff5ec208 | call 0x432050 |
| 0x00473b84 | e817e7fbff84db8b | call 0x4322a0 |
| 0x00473bf3 | e8b8e8fbffc20800 | call 0x4324b0 |
| 0x00473c15 | e8f6e2fbff84c075 | call 0x431f10 |
| 0x00473c48 | e853e9fbff5e59c3 | call 0x4325a0 |
| 0x00473ca2 | e869e2fbff84c074 | call 0x431f10 |
| 0x00473cfc | e8bfe8fbff5ec390 | call 0x4325c0 |
| 0x00473d2d | e8dee1fbff84c00f | call 0x431f10 |
| 0x00473e2b | e8806c00005f5e5b | call 0x47aab0 |
| 0x00473e40 | e86b6c00005f5e5b | call 0x47aab0 |
| 0x00473e5e | e88d931e008bd83b | call 0x65d1f0 |
| 0x00473eb9 | e8526f00008b5424 | call 0x47ae10 |
| 0x00473f14 | e827931e008ad884 | call 0x65d240 |
| 0x00473f71 | e89a6e00008b5424 | call 0x47ae10 |
| 0x00473fcc | e83f6e0000c20400 | call 0x47ae10 |
| 0x0047a9e9 | e8220400008bc65e | call 0x47ae10 |
| 0x0047aa1e | e8ed0300008bc65e | call 0x47ae10 |
| 0x0047ae42 | e8c970fbff84c00f | call 0x431f10 |
| 0x0047aebd | e84e70fbff84c075 | call 0x431f10 |
| 0x0047af15 | e8a676fbff8b5c24 | call 0x4325c0 |
| 0x005bb4ce | e8bd1c0a006a028d | call 0x65d190 |
| 0x005e842a | e8614d07006a028d | call 0x65d190 |
| 0x005fba2d | e85e170600e8e982 | call 0x65d190 |
| 0x00694208 | e8838ffcff6a028d | call 0x65d190 |
| 0x0069472f | e85c8afcff6810e9 | call 0x65d190 |
| 0x00764a3f | e8ccd4ccff84c00f | call 0x431f10 |
| 0x00764ab7 | e804dbccff8d4c24 | call 0x4325c0 |
| 0x00764db6 | e855d1ccff84c00f | call 0x431f10 |
| 0x00764e10 | e8abd7ccff68d07f | call 0x4325c0 |
| 0x00765098 | e8735ed1ff538d4c | call 0x47af10 |
| 0x007650a2 | e869ceccff84c075 | call 0x431f10 |
| 0x007650af | e89c80efff8d4c24 | call 0x65d150 |
| 0x007650b8 | e803d5ccff6a0168 | call 0x4325c0 |
| 0x007650c8 | e8435ed1ff8d4c24 | call 0x47af10 |
| 0x007650e0 | e8dbd4ccff8d4c24 | call 0x4325c0 |
| 0x0076517e | e88d5dd1ff8d8c24 | call 0x47af10 |
| 0x00765249 | e8c25cd1ff538d4c | call 0x47af10 |
| 0x00765253 | e8b8ccccff84c075 | call 0x431f10 |
| 0x00765260 | e8eb7eefff8d4c24 | call 0x65d150 |
| 0x00765269 | e852d3ccff6a0168 | call 0x4325c0 |
| 0x00765279 | e8925cd1ff8d4c24 | call 0x47af10 |
| 0x00765291 | e82ad3ccff8d4c24 | call 0x4325c0 |
| 0x00765339 | e8d25bd1ff8d9424 | call 0x47af10 |
| 0x00765498 | e8735ad1ff538d4c | call 0x47af10 |
| 0x007654a2 | e869caccff84c075 | call 0x431f10 |
| 0x007654af | e89c7cefff8d4c24 | call 0x65d150 |
| 0x007654b8 | e803d1ccff6a0168 | call 0x4325c0 |
| 0x007654c8 | e8435ad1ff8d4c24 | call 0x47af10 |
| 0x007654e0 | e8dbd0ccff8d4c24 | call 0x4325c0 |
| 0x0076553e | e8cd59d1ff8d8c24 | call 0x47af10 |
| 0x00765597 | e87459d1ff6a008d | call 0x47af10 |
| 0x007655a2 | e869c9ccff84c075 | call 0x431f10 |
| 0x007655af | e89c7befff8d4c24 | call 0x65d150 |
| 0x007655b8 | e803d0ccff6a0168 | call 0x4325c0 |
| 0x007655c8 | e84359d1ff8b4c24 | call 0x47af10 |
| 0x007655e1 | e8dacfccff8d4c24 | call 0x4325c0 |
| 0x0076957a | e89119d1ff33db8d | call 0x47af10 |
| 0x007695da | e8e18fccff8d8c24 | call 0x4325c0 |
| 0x00769b3b | e8d013d1ff8d8c24 | call 0x47af10 |
| 0x00769b5f | e8ac13d1ff8d9424 | call 0x47af10 |
| 0x00778760 | e8ab97cbff84c075 | call 0x431f10 |
| 0x0077876d | e8de49eeff8d4c24 | call 0x65d150 |
| 0x00778776 | e8459ecbff8d4c24 | call 0x4325c0 |
| 0x00778786 | e88527d0ff538d4c | call 0x47af10 |
| 0x00778790 | e87b97cbff84c00f | call 0x431f10 |
| 0x00778808 | e8b39dcbffb99035 | call 0x4325c0 |
| 0x00778a4c | e8bf94cbff84c075 | call 0x431f10 |
| 0x00778a5c | e8ef46eeff8d8c24 | call 0x65d150 |
| 0x00778a68 | e8539bcbff8d8c24 | call 0x4325c0 |
| 0x00778a7b | e89024d0ff578d8c | call 0x47af10 |
| 0x00778a88 | e88394cbff84c075 | call 0x431f10 |
| 0x00778b34 | e8879acbff8d4c24 | call 0x4325c0 |
| 0x0077974c | e8bf87cbff84c075 | call 0x431f10 |
| 0x007797e6 | e8d58dcbff8d4c24 | call 0x4325c0 |
| 0x0077984f | e8bc86cbff84c075 | call 0x431f10 |
| 0x0077985c | e8ef38eeff8d4c24 | call 0x65d150 |
| 0x00779865 | e8568dcbff8d4c24 | call 0x4325c0 |
| 0x00779875 | e89616d0ffb80c1b | call 0x47af10 |
| 0x007798e2 | e82986cbff84c074 | call 0x431f10 |
| 0x0077995c | e8af85cbff84c075 | call 0x431f10 |
| 0x007799f6 | e8c58bcbff8d4c24 | call 0x4325c0 |
| 0x00779a5f | e8ac84cbff84c075 | call 0x431f10 |
| 0x00779a6c | e8df36eeff8d4c24 | call 0x65d150 |
| 0x00779a75 | e8468bcbff8d4c24 | call 0x4325c0 |
| 0x00779a85 | e88614d0ffb80c1b | call 0x47af10 |
| 0x00779af2 | e81984cbff84c074 | call 0x431f10 |
| 0x00779b6f | e89c83cbff84c075 | call 0x431f10 |
| 0x00779bfb | e8c089cbff8d4c24 | call 0x4325c0 |
| 0x00779caf | e85c82cbff84c075 | call 0x431f10 |
| 0x00779cbc | e88f34eeff8d4c24 | call 0x65d150 |
| 0x00779cc5 | e8f688cbff8d4c24 | call 0x4325c0 |
| 0x00779cd5 | e83612d0ffb80c1b | call 0x47af10 |
| 0x00779d42 | e8c981cbff84c074 | call 0x431f10 |
| 0x00779def | e81c81cbff84c075 | call 0x431f10 |
| 0x00779e7b | e84087cbff8d4c24 | call 0x4325c0 |
| 0x00779f2f | e8dc7fcbff84c075 | call 0x431f10 |
| 0x00779f3c | e80f32eeff8d4c24 | call 0x65d150 |
| 0x00779f45 | e87686cbff8d4c24 | call 0x4325c0 |
| 0x00779f55 | e8b60fd0ffb80c1b | call 0x47af10 |
| 0x00779fc2 | e8497fcbff84c074 | call 0x431f10 |
| 0x0077a101 | e80a7ecbff84c075 | call 0x431f10 |
| 0x0077a10e | e83d30eeff8d4c24 | call 0x65d150 |
| 0x0077a117 | e8a484cbff6a0168 | call 0x4325c0 |
| 0x0077a127 | e8e40dd0ff538d4c | call 0x47af10 |
| 0x0077a131 | e8da7dcbff84c00f | call 0x431f10 |
| 0x0077a459 | e86281cbff8d4c24 | call 0x4325c0 |

- 共 108 个站点重新解码，全部为 `call` 且目标等于对应 dword 值；严格 E8 命中口径由此确认。
- 说明: 0x47a9e9 的 `call 0x47ae10` 位于 `mov [esi],0x7e1668` 写指令的 5 字节 imm32 尾部之后（是真实后续指令），构成『表基址常量写入后立即 E8 调用其 +8 表项指向地址』的静态共现证据。

### 3-diag2. 对齐+重反汇编 E8 扫描（字节级，目标限于已知候选入口）

- E8 字节模式总数: 81715
- 候选入口数（20 dword .text 值 ∪ 窗口 fld/fmul 操作数 ∪ capstone 目标）: 1137
- 命中候选入口的 E8 模式数: 42246
- 去重命中目标数: 1131

- 报告范围: 仅列出命中 20 个 dword 值的目标（全候选命中去重数 1131，不在表中逐项展开）

| 目标 | 命中数 | 站点(hex, 最多 10) | 16B 对齐 | 重反汇编确认 call |
| --- | --- | --- | --- | --- |
| 0x00431f10 | 29 | 0x473c15, 0x473ca2, 0x473d2d, 0x47ae42, 0x47aebd, 0x764a3f, 0x764db6, 0x7650a2, 0x765253, 0x7654a2 ... | YES | YES |
| 0x00432050 | 1 | 0x473b07 | YES | YES |
| 0x004322a0 | 1 | 0x473b84 | YES | YES |
| 0x004324b0 | 1 | 0x473bf3 | YES | YES |
| 0x004325a0 | 1 | 0x473c48 | YES | YES |
| 0x004325c0 | 27 | 0x473cfc, 0x47af15, 0x764ab7, 0x764e10, 0x7650b8, 0x7650e0, 0x765269, 0x765291, 0x7654b8, 0x7654e0 ... | YES | YES |
| 0x0047aab0 | 2 | 0x473e2b, 0x473e40 | YES | YES |
| 0x0047ae10 | 7 | 0x473a1f, 0x473a6b, 0x473eb9, 0x473f71, 0x473fcc, 0x47a9e9, 0x47aa1e | YES | YES |
| 0x0047af10 | 21 | 0x765098, 0x7650c8, 0x76517e, 0x765249, 0x765279, 0x765339, 0x765498, 0x7654c8, 0x76553e, 0x765597 ... | YES | YES |
| 0x0065d150 | 11 | 0x7650af, 0x765260, 0x7654af, 0x7655af, 0x77876d, 0x778a5c, 0x77985c, 0x779a6c, 0x779cbc, 0x779f3c ... | YES | YES |
| 0x0065d190 | 5 | 0x5bb4ce, 0x5e842a, 0x5fba2d, 0x694208, 0x69472f | YES | YES |
| 0x0065d1f0 | 1 | 0x473e5e | YES | YES |
| 0x0065d240 | 1 | 0x473f14 | YES | YES |

- 该扫描同时约束『目标是已知函数入口候选』『调用点重反汇编为 call』『目标 16B 对齐』，比纯 bytes.find 超集更严格，但候选集由静态观察构造，不能据此升格为符号。

### 3a. 20 个 dword 中落入 .text 的项的 E8 目标命中

| # | dword VA | 值(.text VA) | capstone E8 | bytes.find E8 | 对齐+重反汇编 E8 | 任一命中 | 匹配点数量 | 匹配调用点列表 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 0x007e1668 | 0x00401950 | NO | NO | NO | NO | 0 |  |
| 1 | 0x007e166c | 0x00401940 | NO | NO | NO | NO | 0 |  |
| 2 | 0x007e1670 | 0x0047ae10 | NO | YES | YES | YES | 7 | 0x473a1f, 0x473a6b, 0x473eb9, 0x473f71, 0x473fcc, 0x47a9e9, 0x47aa1e |
| 3 | 0x007e1674 | 0x0065d150 | NO | YES | YES | YES | 11 | 0x7650af, 0x765260, 0x7654af, 0x7655af, 0x77876d, 0x778a5c, 0x77985c, 0x779a6c, 0x779cbc, 0x779f3c, 0x77a10e |
| 4 | 0x007e1678 | 0x0065d190 | NO | YES | YES | YES | 5 | 0x5bb4ce, 0x5e842a, 0x5fba2d, 0x694208, 0x69472f |
| 5 | 0x007e167c | 0x00431f10 | NO | YES | YES | YES | 29 | 0x473c15, 0x473ca2, 0x473d2d, 0x47ae42, 0x47aebd, 0x764a3f, 0x764db6, 0x7650a2, 0x765253, 0x7654a2, 0x7655a2, 0x778760, 0x778790, 0x778a4c, 0x778a88, 0x77974c, 0x77984f, 0x7798e2, 0x77995c, 0x779a5f ... |
| 6 | 0x007e1680 | 0x00431f30 | NO | NO | NO | NO | 0 |  |
| 7 | 0x007e1684 | 0x0047aab0 | NO | YES | YES | YES | 2 | 0x473e2b, 0x473e40 |
| 8 | 0x007e1688 | 0x0047af10 | NO | YES | YES | YES | 21 | 0x765098, 0x7650c8, 0x76517e, 0x765249, 0x765279, 0x765339, 0x765498, 0x7654c8, 0x76553e, 0x765597, 0x7655c8, 0x76957a, 0x769b3b, 0x769b5f, 0x778786, 0x778a7b, 0x779875, 0x779a85, 0x779cd5, 0x779f55 ... |
| 9 | 0x007e168c | 0x004322a0 | NO | YES | YES | YES | 1 | 0x473b84 |
| 10 | 0x007e1690 | 0x004324b0 | NO | YES | YES | YES | 1 | 0x473bf3 |
| 11 | 0x007e1694 | 0x004325a0 | NO | YES | YES | YES | 1 | 0x473c48 |
| 12 | 0x007e1698 | 0x00432050 | NO | YES | YES | YES | 1 | 0x473b07 |
| 13 | 0x007e169c | 0x004325c0 | NO | YES | YES | YES | 27 | 0x473cfc, 0x47af15, 0x764ab7, 0x764e10, 0x7650b8, 0x7650e0, 0x765269, 0x765291, 0x7654b8, 0x7654e0, 0x7655b8, 0x7655e1, 0x7695da, 0x778776, 0x778808, 0x778a68, 0x778b34, 0x7797e6, 0x779865, 0x7799f6 ... |
| 14 | 0x007e16a0 | 0x0065d1f0 | NO | YES | YES | YES | 1 | 0x473e5e |
| 15 | 0x007e16a4 | 0x0065d240 | NO | YES | YES | YES | 1 | 0x473f14 |
| 16 | 0x007e16a8 | 0x0065ca70 | NO | NO | NO | NO | 0 |  |
| 18 | 0x007e16b0 | 0x004019a0 | NO | NO | NO | NO | 0 |  |
| 19 | 0x007e16b4 | 0x00401940 | NO | NO | NO | NO | 0 |  |

### 3b. 0x7e1668+8 = 0x47ae10 单独核验

- 0x007e1670 内容 = 0x0047ae10
- capstone 解码 E8 目标: NO (匹配 0 点)
- bytes.find E8 模式: YES (匹配 7 点)
- 对齐+重反汇编 E8: YES (匹配 7 点)
- 是否为已观测 E8 模式（任一命中）: YES
- 合并匹配点数量: 7
- 匹配点列表: 0x473a1f, 0x473a6b, 0x473eb9, 0x473f71, 0x473fcc, 0x47a9e9, 0x47aa1e

## 4. 0x47af10 窗口反汇编（detail=True，窗口从 0x47ae00 起 0x400 B，覆盖 0x47af10）

- 窗口: 0x0047ae00..0x0047b200 (1024 B, 远小于 64KB)

| 地址 | 字节 | 指令 |
| --- | --- | --- |
| 0x0047ae00 | 5e | pop esi |
| 0x0047ae01 | c3 | ret  |
| 0x0047ae02 | 90 | nop  |
| 0x0047ae03 | 90 | nop  |
| 0x0047ae04 | 90 | nop  |
| 0x0047ae05 | 90 | nop  |
| 0x0047ae06 | 90 | nop  |
| 0x0047ae07 | 90 | nop  |
| 0x0047ae08 | 90 | nop  |
| 0x0047ae09 | 90 | nop  |
| 0x0047ae0a | 90 | nop  |
| 0x0047ae0b | 90 | nop  |
| 0x0047ae0c | 90 | nop  |
| 0x0047ae0d | 90 | nop  |
| 0x0047ae0e | 90 | nop  |
| 0x0047ae0f | 90 | nop  |
| 0x0047ae10 | 8b442404 | mov eax, dword ptr [esp + 4] |
| 0x0047ae14 | 81ec04010000 | sub esp, 0x104 |
| 0x0047ae1a | 53 | push ebx |
| 0x0047ae1b | 55 | push ebp |
| 0x0047ae1c | 56 | push esi |
| 0x0047ae1d | 57 | push edi |
| 0x0047ae1e | 8bd9 | mov ebx, ecx |
| 0x0047ae20 | 50 | push eax |
| 0x0047ae21 | e85a70fbff | call 0x431e80 |
| 0x0047ae26 | 8a4354 | mov al, byte ptr [ebx + 0x54] |
| 0x0047ae29 | 84c0 | test al, al |
| 0x0047ae2b | 0f85bf000000 | jne 0x47aef0 |
| 0x0047ae31 | a110e48900 | mov eax, dword ptr [0x89e410] |
| 0x0047ae36 | 85c0 | test eax, eax |
| 0x0047ae38 | 0f84b2000000 | je 0x47aef0 |
| 0x0047ae3e | 6a00 | push 0 |
| 0x0047ae40 | 8bcb | mov ecx, ebx |
| 0x0047ae42 | e8c970fbff | call 0x431f10 |
| 0x0047ae47 | 84c0 | test al, al |
| 0x0047ae49 | 0f85a1000000 | jne 0x47aef0 |
| 0x0047ae4f | 8b2d10e48900 | mov ebp, dword ptr [0x89e410] |
| 0x0047ae55 | 85ed | test ebp, ebp |
| 0x0047ae57 | 7474 | je 0x47aecd |
| 0x0047ae59 | 8b7d04 | mov edi, dword ptr [ebp + 4] |
| 0x0047ae5c | 83c9ff | or ecx, 0xffffffff |
| 0x0047ae5f | 33c0 | xor eax, eax |
| 0x0047ae61 | 8d542410 | lea edx, [esp + 0x10] |
| 0x0047ae65 | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047ae67 | f7d1 | not ecx |
| 0x0047ae69 | 2bf9 | sub edi, ecx |
| 0x0047ae6b | 8bc1 | mov eax, ecx |
| 0x0047ae6d | 8bf7 | mov esi, edi |
| 0x0047ae6f | 8bfa | mov edi, edx |
| 0x0047ae71 | 8d542410 | lea edx, [esp + 0x10] |
| 0x0047ae75 | c1e902 | shr ecx, 2 |
| 0x0047ae78 | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047ae7a | 8bc8 | mov ecx, eax |
| 0x0047ae7c | 33c0 | xor eax, eax |
| 0x0047ae7e | 83e103 | and ecx, 3 |
| 0x0047ae81 | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047ae83 | 8bbc2418010000 | mov edi, dword ptr [esp + 0x118] |
| 0x0047ae8a | 83c9ff | or ecx, 0xffffffff |
| 0x0047ae8d | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047ae8f | f7d1 | not ecx |
| 0x0047ae91 | 2bf9 | sub edi, ecx |
| 0x0047ae93 | 8bf7 | mov esi, edi |
| 0x0047ae95 | 8bfa | mov edi, edx |
| 0x0047ae97 | 8bd1 | mov edx, ecx |
| 0x0047ae99 | 83c9ff | or ecx, 0xffffffff |
| 0x0047ae9c | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047ae9e | 8bca | mov ecx, edx |
| 0x0047aea0 | 4f | dec edi |
| 0x0047aea1 | c1e902 | shr ecx, 2 |
| 0x0047aea4 | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047aea6 | 8bca | mov ecx, edx |
| 0x0047aea8 | 8d442410 | lea eax, [esp + 0x10] |
| 0x0047aeac | 83e103 | and ecx, 3 |
| 0x0047aeaf | 50 | push eax |
| 0x0047aeb0 | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047aeb2 | 8bcb | mov ecx, ebx |
| 0x0047aeb4 | e8c76ffbff | call 0x431e80 |
| 0x0047aeb9 | 6a00 | push 0 |
| 0x0047aebb | 8bcb | mov ecx, ebx |
| 0x0047aebd | e84e70fbff | call 0x431f10 |
| 0x0047aec2 | 84c0 | test al, al |
| 0x0047aec4 | 7516 | jne 0x47aedc |
| 0x0047aec6 | 8b6d00 | mov ebp, dword ptr [ebp] |
| 0x0047aec9 | 85ed | test ebp, ebp |
| 0x0047aecb | 758c | jne 0x47ae59 |
| 0x0047aecd | 8b842418010000 | mov eax, dword ptr [esp + 0x118] |
| 0x0047aed4 | 8bcb | mov ecx, ebx |
| 0x0047aed6 | 50 | push eax |
| 0x0047aed7 | e8a46ffbff | call 0x431e80 |
| 0x0047aedc | 8b13 | mov edx, dword ptr [ebx] |
| 0x0047aede | 8bcb | mov ecx, ebx |
| 0x0047aee0 | ff5204 | call dword ptr [edx + 4] |
| 0x0047aee3 | 5f | pop edi |
| 0x0047aee4 | 5e | pop esi |
| 0x0047aee5 | 5d | pop ebp |
| 0x0047aee6 | 5b | pop ebx |
| 0x0047aee7 | 81c404010000 | add esp, 0x104 |
| 0x0047aeed | c20400 | ret 4 |
| 0x0047aef0 | 8b03 | mov eax, dword ptr [ebx] |
| 0x0047aef2 | 8bcb | mov ecx, ebx |
| 0x0047aef4 | ff5004 | call dword ptr [eax + 4] |
| 0x0047aef7 | 5f | pop edi |
| 0x0047aef8 | 5e | pop esi |
| 0x0047aef9 | 5d | pop ebp |
| 0x0047aefa | 5b | pop ebx |
| 0x0047aefb | 81c404010000 | add esp, 0x104 |
| 0x0047af01 | c20400 | ret 4 |
| 0x0047af04 | 90 | nop  |
| 0x0047af05 | 90 | nop  |
| 0x0047af06 | 90 | nop  |
| 0x0047af07 | 90 | nop  |
| 0x0047af08 | 90 | nop  |
| 0x0047af09 | 90 | nop  |
| 0x0047af0a | 90 | nop  |
| 0x0047af0b | 90 | nop  |
| 0x0047af0c | 90 | nop  |
| 0x0047af0d | 90 | nop  |
| 0x0047af0e | 90 | nop  |
| 0x0047af0f | 90 | nop  |
| 0x0047af10 | 53 | push ebx |
| 0x0047af11 | 56 | push esi |
| 0x0047af12 | 57 | push edi |
| 0x0047af13 | 8bf1 | mov esi, ecx |
| 0x0047af15 | e8a676fbff | call 0x4325c0 |
| 0x0047af1a | 8b5c2410 | mov ebx, dword ptr [esp + 0x10] |
| 0x0047af1e | 85db | test ebx, ebx |
| 0x0047af20 | 750b | jne 0x47af2d |
| 0x0047af22 | 8b06 | mov eax, dword ptr [esi] |
| 0x0047af24 | 53 | push ebx |
| 0x0047af25 | 53 | push ebx |
| 0x0047af26 | 6a02 | push 2 |
| 0x0047af28 | 8bce | mov ecx, esi |
| 0x0047af2a | ff5040 | call dword ptr [eax + 0x40] |
| 0x0047af2d | 8a4654 | mov al, byte ptr [esi + 0x54] |
| 0x0047af30 | 8b7c2414 | mov edi, dword ptr [esp + 0x14] |
| 0x0047af34 | 84c0 | test al, al |
| 0x0047af36 | 751b | jne 0x47af53 |
| 0x0047af38 | 83ff02 | cmp edi, 2 |
| 0x0047af3b | 7416 | je 0x47af53 |
| 0x0047af3d | 8b16 | mov edx, dword ptr [esi] |
| 0x0047af3f | 53 | push ebx |
| 0x0047af40 | 8bce | mov ecx, esi |
| 0x0047af42 | ff5208 | call dword ptr [edx + 8] |
| 0x0047af45 | 57 | push edi |
| 0x0047af46 | 8bce | mov ecx, esi |
| 0x0047af48 | e82370fbff | call 0x431f70 |
| 0x0047af4d | 5f | pop edi |
| 0x0047af4e | 5e | pop esi |
| 0x0047af4f | 5b | pop ebx |
| 0x0047af50 | c20800 | ret 8 |
| 0x0047af53 | 53 | push ebx |
| 0x0047af54 | 8bce | mov ecx, esi |
| 0x0047af56 | e8256ffbff | call 0x431e80 |
| 0x0047af5b | 57 | push edi |
| 0x0047af5c | 8bce | mov ecx, esi |
| 0x0047af5e | e80d70fbff | call 0x431f70 |
| 0x0047af63 | 5f | pop edi |
| 0x0047af64 | 5e | pop esi |
| 0x0047af65 | 5b | pop ebx |
| 0x0047af66 | c20800 | ret 8 |
| 0x0047af69 | 90 | nop  |
| 0x0047af6a | 90 | nop  |
| 0x0047af6b | 90 | nop  |
| 0x0047af6c | 90 | nop  |
| 0x0047af6d | 90 | nop  |
| 0x0047af6e | 90 | nop  |
| 0x0047af6f | 90 | nop  |
| 0x0047af70 | 81ec44020000 | sub esp, 0x244 |
| 0x0047af76 | 53 | push ebx |
| 0x0047af77 | 55 | push ebp |
| 0x0047af78 | 8be9 | mov ebp, ecx |
| 0x0047af7a | 56 | push esi |
| 0x0047af7b | 85ed | test ebp, ebp |
| 0x0047af7d | 57 | push edi |
| 0x0047af7e | 0f842a010000 | je 0x47b0ae |
| 0x0047af84 | a1ecc88100 | mov eax, dword ptr [0x81c8ec] |
| 0x0047af89 | 83f8ff | cmp eax, -1 |
| 0x0047af8c | 7411 | je 0x47af9f |
| 0x0047af8e | 50 | push eax |
| 0x0047af8f | ff1500137e00 | call dword ptr [0x7e1300] |
| 0x0047af95 | c705ecc88100ffffffff | mov dword ptr [0x81c8ec], 0xffffffff |
| 0x0047af9f | 8bfd | mov edi, ebp |
| 0x0047afa1 | 83c9ff | or ecx, 0xffffffff |
| 0x0047afa4 | 33c0 | xor eax, eax |
| 0x0047afa6 | 8d542410 | lea edx, [esp + 0x10] |
| 0x0047afaa | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047afac | f7d1 | not ecx |
| 0x0047afae | 2bf9 | sub edi, ecx |
| 0x0047afb0 | 8bc1 | mov eax, ecx |
| 0x0047afb2 | 8bf7 | mov esi, edi |
| 0x0047afb4 | 8bfa | mov edi, edx |
| 0x0047afb6 | 8d542410 | lea edx, [esp + 0x10] |
| 0x0047afba | c1e902 | shr ecx, 2 |
| 0x0047afbd | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047afbf | 8bc8 | mov ecx, eax |
| 0x0047afc1 | 83e103 | and ecx, 3 |
| 0x0047afc4 | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047afc6 | 8d8c2414010000 | lea ecx, [esp + 0x114] |
| 0x0047afcd | 51 | push ecx |
| 0x0047afce | 52 | push edx |
| 0x0047afcf | ff1508127e00 | call dword ptr [0x7e1208] |
| 0x0047afd5 | 8bd0 | mov edx, eax |
| 0x0047afd7 | 83faff | cmp edx, -1 |
| 0x0047afda | 7444 | je 0x47b020 |
| 0x0047afdc | f784241401000016010000 | test dword ptr [esp + 0x114], 0x116 |
| 0x0047afe7 | 7537 | jne 0x47b020 |
| 0x0047afe9 | 8dbc2440010000 | lea edi, [esp + 0x140] |
| 0x0047aff0 | 83c9ff | or ecx, 0xffffffff |
| 0x0047aff3 | 33c0 | xor eax, eax |
| 0x0047aff5 | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047aff7 | f7d1 | not ecx |
| 0x0047aff9 | 2bf9 | sub edi, ecx |
| 0x0047affb | 8bc1 | mov eax, ecx |
| 0x0047affd | 8bf7 | mov esi, edi |
| 0x0047afff | 8bfd | mov edi, ebp |
| 0x0047b001 | c1e902 | shr ecx, 2 |
| 0x0047b004 | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047b006 | 8bc8 | mov ecx, eax |
| 0x0047b008 | b001 | mov al, 1 |
| 0x0047b00a | 83e103 | and ecx, 3 |
| 0x0047b00d | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047b00f | 5f | pop edi |
| 0x0047b010 | 5e | pop esi |
| 0x0047b011 | 5d | pop ebp |
| 0x0047b012 | 8915ecc88100 | mov dword ptr [0x81c8ec], edx |
| 0x0047b018 | 5b | pop ebx |
| 0x0047b019 | 81c444020000 | add esp, 0x244 |
| 0x0047b01f | c3 | ret  |
| 0x0047b020 | 8b1d10e48900 | mov ebx, dword ptr [0x89e410] |
| 0x0047b026 | 85db | test ebx, ebx |
| 0x0047b028 | 0f8480000000 | je 0x47b0ae |
| 0x0047b02e | 8b7b04 | mov edi, dword ptr [ebx + 4] |
| 0x0047b031 | 83c9ff | or ecx, 0xffffffff |
| 0x0047b034 | 33c0 | xor eax, eax |
| 0x0047b036 | 8d542410 | lea edx, [esp + 0x10] |
| 0x0047b03a | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047b03c | f7d1 | not ecx |
| 0x0047b03e | 2bf9 | sub edi, ecx |
| 0x0047b040 | 8bc1 | mov eax, ecx |
| 0x0047b042 | 8bf7 | mov esi, edi |
| 0x0047b044 | 8bfa | mov edi, edx |
| 0x0047b046 | 8d542410 | lea edx, [esp + 0x10] |
| 0x0047b04a | c1e902 | shr ecx, 2 |
| 0x0047b04d | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047b04f | 8bc8 | mov ecx, eax |
| 0x0047b051 | 33c0 | xor eax, eax |
| 0x0047b053 | 83e103 | and ecx, 3 |
| 0x0047b056 | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047b058 | 8bfd | mov edi, ebp |
| 0x0047b05a | 83c9ff | or ecx, 0xffffffff |
| 0x0047b05d | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047b05f | f7d1 | not ecx |
| 0x0047b061 | 2bf9 | sub edi, ecx |
| 0x0047b063 | 8bf7 | mov esi, edi |
| 0x0047b065 | 8bfa | mov edi, edx |
| 0x0047b067 | 8bd1 | mov edx, ecx |
| 0x0047b069 | 83c9ff | or ecx, 0xffffffff |
| 0x0047b06c | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047b06e | 8bca | mov ecx, edx |
| 0x0047b070 | 4f | dec edi |
| 0x0047b071 | c1e902 | shr ecx, 2 |
| 0x0047b074 | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047b076 | 8bca | mov ecx, edx |
| 0x0047b078 | 8d842414010000 | lea eax, [esp + 0x114] |
| 0x0047b07f | 83e103 | and ecx, 3 |
| 0x0047b082 | 50 | push eax |
| 0x0047b083 | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047b085 | 8d4c2414 | lea ecx, [esp + 0x14] |
| 0x0047b089 | 51 | push ecx |
| 0x0047b08a | ff1508127e00 | call dword ptr [0x7e1208] |
| 0x0047b090 | 8bd0 | mov edx, eax |
| 0x0047b092 | 83faff | cmp edx, -1 |
| 0x0047b095 | 7411 | je 0x47b0a8 |
| 0x0047b097 | f784241401000016010000 | test dword ptr [esp + 0x114], 0x116 |
| 0x0047b0a2 | 0f8441ffffff | je 0x47afe9 |
| 0x0047b0a8 | 8b1b | mov ebx, dword ptr [ebx] |
| 0x0047b0aa | 85db | test ebx, ebx |
| 0x0047b0ac | 7580 | jne 0x47b02e |
| 0x0047b0ae | 5f | pop edi |
| 0x0047b0af | 5e | pop esi |
| 0x0047b0b0 | 5d | pop ebp |
| 0x0047b0b1 | 32c0 | xor al, al |
| 0x0047b0b3 | 5b | pop ebx |
| 0x0047b0b4 | 81c444020000 | add esp, 0x244 |
| 0x0047b0ba | c3 | ret  |
| 0x0047b0bb | 90 | nop  |
| 0x0047b0bc | 90 | nop  |
| 0x0047b0bd | 90 | nop  |
| 0x0047b0be | 90 | nop  |
| 0x0047b0bf | 90 | nop  |
| 0x0047b0c0 | 81ec40010000 | sub esp, 0x140 |
| 0x0047b0c6 | 53 | push ebx |
| 0x0047b0c7 | 8bd9 | mov ebx, ecx |
| 0x0047b0c9 | 85db | test ebx, ebx |
| 0x0047b0cb | 744d | je 0x47b11a |
| 0x0047b0cd | a1ecc88100 | mov eax, dword ptr [0x81c8ec] |
| 0x0047b0d2 | 83f8ff | cmp eax, -1 |
| 0x0047b0d5 | 7440 | je 0x47b117 |
| 0x0047b0d7 | 8d4c2404 | lea ecx, [esp + 4] |
| 0x0047b0db | 51 | push ecx |
| 0x0047b0dc | 50 | push eax |
| 0x0047b0dd | ff150c127e00 | call dword ptr [0x7e120c] |
| 0x0047b0e3 | 83f801 | cmp eax, 1 |
| 0x0047b0e6 | 752f | jne 0x47b117 |
| 0x0047b0e8 | 56 | push esi |
| 0x0047b0e9 | 57 | push edi |
| 0x0047b0ea | 8d7c2438 | lea edi, [esp + 0x38] |
| 0x0047b0ee | 83c9ff | or ecx, 0xffffffff |
| 0x0047b0f1 | 33c0 | xor eax, eax |
| 0x0047b0f3 | f2ae | repne scasb al, byte ptr es:[edi] |
| 0x0047b0f5 | f7d1 | not ecx |
| 0x0047b0f7 | 2bf9 | sub edi, ecx |
| 0x0047b0f9 | b001 | mov al, 1 |
| 0x0047b0fb | 8bd1 | mov edx, ecx |
| 0x0047b0fd | 8bf7 | mov esi, edi |
| 0x0047b0ff | 8bfb | mov edi, ebx |
| 0x0047b101 | c1e902 | shr ecx, 2 |
| 0x0047b104 | f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi] |
| 0x0047b106 | 8bca | mov ecx, edx |
| 0x0047b108 | 83e103 | and ecx, 3 |
| 0x0047b10b | f3a4 | rep movsb byte ptr es:[edi], byte ptr [esi] |
| 0x0047b10d | 5f | pop edi |
| 0x0047b10e | 5e | pop esi |
| 0x0047b10f | 5b | pop ebx |
| 0x0047b110 | 81c440010000 | add esp, 0x140 |
| 0x0047b116 | c3 | ret  |
| 0x0047b117 | c60300 | mov byte ptr [ebx], 0 |
| 0x0047b11a | 32c0 | xor al, al |
| 0x0047b11c | 5b | pop ebx |
| 0x0047b11d | 81c440010000 | add esp, 0x140 |
| 0x0047b123 | c3 | ret  |
| 0x0047b124 | 90 | nop  |
| 0x0047b125 | 90 | nop  |
| 0x0047b126 | 90 | nop  |
| 0x0047b127 | 90 | nop  |
| 0x0047b128 | 90 | nop  |
| 0x0047b129 | 90 | nop  |
| 0x0047b12a | 90 | nop  |
| 0x0047b12b | 90 | nop  |
| 0x0047b12c | 90 | nop  |
| 0x0047b12d | 90 | nop  |
| 0x0047b12e | 90 | nop  |
| 0x0047b12f | 90 | nop  |
| 0x0047b130 | a1ecc88100 | mov eax, dword ptr [0x81c8ec] |
| 0x0047b135 | 83f8ff | cmp eax, -1 |
| 0x0047b138 | 7411 | je 0x47b14b |
| 0x0047b13a | 50 | push eax |
| 0x0047b13b | ff1500137e00 | call dword ptr [0x7e1300] |
| 0x0047b141 | c705ecc88100ffffffff | mov dword ptr [0x81c8ec], 0xffffffff |
| 0x0047b14b | c3 | ret  |
| 0x0047b14c | 90 | nop  |
| 0x0047b14d | 90 | nop  |
| 0x0047b14e | 90 | nop  |
| 0x0047b14f | 90 | nop  |
| 0x0047b150 | dd0510177e00 | fld qword ptr [0x7e1710] |
| 0x0047b156 | dd0508177e00 | fld qword ptr [0x7e1708] |
| 0x0047b15c | e84fde3400 | call 0x7c8fb0 |
| 0x0047b161 | dcc0 | fadd st(0), st(0) |
| 0x0047b163 | 83ec08 | sub esp, 8 |
| 0x0047b166 | dd1c24 | fstp qword ptr [esp] |
| 0x0047b169 | e8d2fa0400 | call 0x4cac40 |
| 0x0047b16e | dd1d50e78900 | fstp qword ptr [0x89e750] |
| 0x0047b174 | 83c408 | add esp, 8 |
| 0x0047b177 | c3 | ret  |
| 0x0047b178 | 90 | nop  |
| 0x0047b179 | 90 | nop  |
| 0x0047b17a | 90 | nop  |
| 0x0047b17b | 90 | nop  |
| 0x0047b17c | 90 | nop  |
| 0x0047b17d | 90 | nop  |
| 0x0047b17e | 90 | nop  |
| 0x0047b17f | 90 | nop  |
| 0x0047b180 | dd0550e78900 | fld qword ptr [0x89e750] |
| 0x0047b186 | dc35a84e7e00 | fdiv qword ptr [0x7e4ea8] |
| 0x0047b18c | dd1db8e78900 | fstp qword ptr [0x89e7b8] |
| 0x0047b192 | c3 | ret  |
| 0x0047b193 | 90 | nop  |
| 0x0047b194 | 90 | nop  |
| 0x0047b195 | 90 | nop  |
| 0x0047b196 | 90 | nop  |
| 0x0047b197 | 90 | nop  |
| 0x0047b198 | 90 | nop  |
| 0x0047b199 | 90 | nop  |
| 0x0047b19a | 90 | nop  |
| 0x0047b19b | 90 | nop  |
| 0x0047b19c | 90 | nop  |
| 0x0047b19d | 90 | nop  |
| 0x0047b19e | 90 | nop  |
| 0x0047b19f | 90 | nop  |
| 0x0047b1a0 | dd0518177e00 | fld qword ptr [0x7e1718] |
| 0x0047b1a6 | dc35b8e78900 | fdiv qword ptr [0x89e7b8] |
| 0x0047b1ac | dd1da0e78900 | fstp qword ptr [0x89e7a0] |
| 0x0047b1b2 | c3 | ret  |
| 0x0047b1b3 | 90 | nop  |
| 0x0047b1b4 | 90 | nop  |
| 0x0047b1b5 | 90 | nop  |
| 0x0047b1b6 | 90 | nop  |
| 0x0047b1b7 | 90 | nop  |
| 0x0047b1b8 | 90 | nop  |
| 0x0047b1b9 | 90 | nop  |
| 0x0047b1ba | 90 | nop  |
| 0x0047b1bb | 90 | nop  |
| 0x0047b1bc | 90 | nop  |
| 0x0047b1bd | 90 | nop  |
| 0x0047b1be | 90 | nop  |
| 0x0047b1bf | 90 | nop  |
| 0x0047b1c0 | dd05b04e7e00 | fld qword ptr [0x7e4eb0] |
| 0x0047b1c6 | dc0d20177e00 | fmul qword ptr [0x7e1720] |
| 0x0047b1cc | dd1d98e78900 | fstp qword ptr [0x89e798] |
| 0x0047b1d2 | c3 | ret  |
| 0x0047b1d3 | 90 | nop  |
| 0x0047b1d4 | 90 | nop  |
| 0x0047b1d5 | 90 | nop  |
| 0x0047b1d6 | 90 | nop  |
| 0x0047b1d7 | 90 | nop  |
| 0x0047b1d8 | 90 | nop  |
| 0x0047b1d9 | 90 | nop  |
| 0x0047b1da | 90 | nop  |
| 0x0047b1db | 90 | nop  |
| 0x0047b1dc | 90 | nop  |
| 0x0047b1dd | 90 | nop  |
| 0x0047b1de | 90 | nop  |
| 0x0047b1df | 90 | nop  |
| 0x0047b1e0 | dd05b04e7e00 | fld qword ptr [0x7e4eb0] |
| 0x0047b1e6 | dc0d28177e00 | fmul qword ptr [0x7e1728] |
| 0x0047b1ec | dd1d58e78900 | fstp qword ptr [0x89e758] |
| 0x0047b1f2 | c3 | ret  |
| 0x0047b1f3 | 90 | nop  |
| 0x0047b1f4 | 90 | nop  |
| 0x0047b1f5 | 90 | nop  |
| 0x0047b1f6 | 90 | nop  |
| 0x0047b1f7 | 90 | nop  |
| 0x0047b1f8 | 90 | nop  |
| 0x0047b1f9 | 90 | nop  |
| 0x0047b1fa | 90 | nop  |
| 0x0047b1fb | 90 | nop  |
| 0x0047b1fc | 90 | nop  |
| 0x0047b1fd | 90 | nop  |
| 0x0047b1fe | 90 | nop  |
| 0x0047b1ff | 90 | nop  |

### 4a. 目标间接 call 与基址寄存器加载指令

- 命中 call [eax+0x40] / call [edx+8] 数量: 2

#### call 站点 0x0047af2a: `call dword ptr [eax + 0x40]` (字节 `ff5040`, 偏移 0x40, 基址寄存器 eax)

- 基址寄存器 eax 来源为对象字段 `[esi]`（非绝对地址），不能在静态下把它与 0x007e1668 表基址建立等式。
- 仅按字节偏移算术对应: call `[eax+0x40]` → 相对 0x007e1668 的字节偏移 = 0x40 (64 B)，对应第 16 个 dword
- 第 16 个 dword 内容 = 0x0065ca70
- 注: 以上仅为算术对应，不归因语义；实际基址加载值来自运行时 [esi]。
- 供核查: 最近写入 eax 的指令 0x0047af22 `mov eax, dword ptr [esi]` 字节 `8b06`

#### call 站点 0x0047af42: `call dword ptr [edx + 8]` (字节 `ff5208`, 偏移 0x8, 基址寄存器 edx)

- 基址寄存器 edx 来源为对象字段 `[esi]`（非绝对地址），不能在静态下把它与 0x007e1668 表基址建立等式。
- 仅按字节偏移算术对应: call `[edx+0x8]` → 相对 0x007e1668 的字节偏移 = 0x8 (8 B)，对应第 2 个 dword
- 第 2 个 dword 内容 = 0x0047ae10
- 注: 以上仅为算术对应，不归因语义；实际基址加载值来自运行时 [esi]。
- 供核查: 最近写入 edx 的指令 0x0047af3d `mov edx, dword ptr [esi]` 字节 `8b16`


## 5. 正反控（同命令输出）

### 5a. 正控: 0x47a9e3 处 `c70668167e00` 写入 0x7e1668

- 0x0047a9e3 字节: `c70668167e00`
- 期望: `c70668167e00`; 一致: YES
- 解码: `mov dword ptr [esi], 0x7e1668`
- 0x007e1670 内容读取 = 0x0047ae10
- 是否等于 0x47ae10: YES

### 5b. 反控: 错锚 0x7e1669 起始的 c706 写命中 0

- 0x007e1669 字节: `1940004019`
- 以 `c706` 起始: NO (命中 0)
- 0x007e166a 内容读取 = 0x19400040
- 是否等于 0x47ae10: NO (反控预期 NO)
- 说明: 反控仅作控制，不采信。

## 6. 结论表（H1/H2/H3）

- 20 项中 .text 值数量: 19
- E8 目标命中数量（任一口径）: 13
- E8 目标命中数量（严格：对齐+重反汇编）: 13
- 非 .text 值数量: 1 (另有未映射: 0)

| 假设 | 支持证据 | 仍缺证据 | 判定 |
| --- | --- | --- | --- |
| H1 (dword 函数表) | 19 项落入 .text；严格口径 13 项命中 E8 目标（任一口径 13 项）；0x47a9e9 在写 0x7e1668 后立即 E8 调用其 +8 表项值 0x47ae10 | 未证明 .text 值在 0x47af10 间接调用处被用作函数指针；未证明表边界与条目语义；未追踪写入来源与生命周期 | 部分支持，不足闭合 |
| H2 (普通对象/结构首字段) | 1 项非 .text 值；0x7e1668 被 `mov dword ptr [esi], 0x7e1668` 写入（仅证明该 VA 被作为地址常量赋给 [esi），无表索引证据 | 未证明 0x47ae10 等 .text 值不是函数指针；未证明对象类型 | 弱支持 |
| H3 (静态无法区分) | 即使存在 .text 值也无法仅凭内容证明调用语义；严格口径命中 13 项仍不足以闭合 | 需运行期采样或类型信息 | 保留 |

**结论**: 存在多个 .text 值且严格口径命中 E8 目标（13 项），H1 获得部分支持；0x47a9e9 的共现证据加强了 +8 表项的函数入口语义，但未证明 0x47af10 间接调用表归属，仍保留 H2/H3。禁止升格符号。

<!-- 脚本实测耗时(秒): 4.055 -->
