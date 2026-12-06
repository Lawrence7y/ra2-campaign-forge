# R91 执行报告 · gamemd.exe 对象模型安装侧普查

## 方法

- 二进制：`ra2bench/gamemd.exe`，只读。PE 段表：`.text` `[0x401000,0x7E038D)`，`.rdata` `[0x7E1000,0x811074)`，`.data` `[0x812000,0xB79BE4)`。
- 反汇编：`i686-w64-mingw32-objdump -d`，AT&T 语法。地址行数 1392516。
- 解析目标形态：`movl $0x<imm>,OFF(%reg)`，OFF ∈ {0, 4, 0x14, 0x30}。objdump 偏移 0 有两种打印形态：`0x0(%reg)` 与 `(%reg)`，两者都按 offset 0 统计。
- vtable 判据（原样使用调度卡）：V 在 .rdata；COL=dword[V-4] 在 .rdata 且 dword[COL]==0 且 dword[COL+0xC]=TD 在 .data 且 dword[TD]==0x7F9594 且 TD+8 起为 `.?A`；dword[V] 在 .text。
- 基本块划分：地址行序列中遇 `j*`/`call`/`ret*`/`loop*`/`hlt`/`ud2` 结束当前块并开新块；共 2726 块（编号 0..2725）。二进制无函数符号，objdump 仅输出单一 `.text` 标签，故交集以 (基址寄存器, 基本块编号) 为对象粒度。

## 1. 各偏移的立即数写入站点

| 偏移 | 站点总数 | 目标为 vtable | 目标非 vtable |
|---|---:|---:|---:|
| 0x00 | 3711 | 2866 | 845 |
| 0x04 | 1556 | 383 | 1173 |
| 0x14 | 704 | 114 | 590 |
| 0x30 | 180 | 38 | 142 |

偏移 0 写入的 vtable 目标去重数：843。偏移 0 写入的非 vtable 立即数去重数：71（含 0x0..0x7, 0xA, 0x14, 0x13C, 0x3EC, 0x51E, 0x51F, 0x10000, 0x43C2F8, 0x7BF240, 0xFFFFFFFF）。

偏移 0 的 vtable 写入按基址寄存器分布：8 个寄存器（eax, ebp, ebx, ecx, edi, edx, esi, esp）均出现。

## 2. vtable 判据核验

- 正控：`0x7E1668` 满足判据全部 5 项，且作为偏移 0 写入目标出现 13 次（8 次 `(%esi)`/`(%edi)`，5 次 `0x0(%esp)`）。首个站点 `0x401953: c7 06 68 16 7e 00  movl $0x7E1668,(%esi)`。
- 反控：`0x401000`（.text 地址）不满足判据，且未作为偏移 0 写入目标出现。
- 全库 rdata 中 dword 指向 .text 的候选：14965；通过判据的 vtable 地址：1214。
- 偏移 0 写入的 843 个去重 vtable 地址全部属于该 1214 地址集合。
- 偏移 0 写入的 71 个非 vtable 立即数全部不满足判据。

## 3. 交集统计（同一对象：同基址寄存器 + 同基本块）

交集定义为：存在偏移 0 的 vtable 写入站点与偏移 X 的写入站点，二者基址寄存器相同且基本块编号相同。

| 对照偏移 | 同 (寄存器,基本块) 交集数 | 同寄存器全局交集（寄存器数） | 同寄存器且地址距离 ≤0x40 的站点对数 |
|---|---:|---:|---:|
| 0x30 | 5 | 7 | 7 |
| 0x14 | 158 | 8 | 255 |

偏移 0x30 的 5 组交集（VT 站点 / 0x30 站点 / 寄存器 / 块号）：

| VT 地址 | VT 指令 | 0x30 指令 | reg | bb |
|---|---|---|---|---|
| 0x7E5CE4 | 0x4A08BA `(%esi)` | 0x4A08B0 `0x30(%esi)<-0xA` | esi | 38263 |
| 0x7F0810 | 0x65B416 `(%esi)` | 0x65B3FD `0x30(%esi)<-0x0` | esi | 150834 |
| 0x7F2FCC | 0x6AACD4 `(%esi)` | 0x6AACCD `0x30(%esi)<-0x0` | esi | 170829 |
| 0x7F3EA0 | 0x6C6588 `(%esi)` | 0x6C657E `0x30(%esi)<-0x0` | esi | 178810 |
| 0x7F3EA0 | 0x6C65FE `(%esi)` | 0x6C65F0 `0x30(%esi)<-0x0` | esi | 178820 |

偏移 0x14 的 158 组交集中，前 8 组：

| VT 地址 | VT 指令 | 0x14 指令 | reg | bb |
|---|---|---|---|---|
| 0x7E17AC | 0x412888 `(%esi)` | 0x41288E `0x14(%esi)<-0xA` | esi | 4768 |
| 0x7E37CC | 0x42A729 `(%edi)` | 0x42A72F `0x14(%edi)<-0xA` | edi | 10656 |
| 0x7E38B0 | 0x42E703 `(%ebx)` | 0x42E709 `0x14(%ebx)<-0xA` | ebx | 11566 |
| 0x7E3890 | 0x42E722 `(%ebx)` | 0x42E728 `0x14(%ebx)<-0xA` | ebx | 11567 |
| 0x7E3890 | 0x42E73E `(%ebx)` | 0x42E744 `0x14(%ebx)<-0xA` | ebx | 11568 |
| 0x7E38B0 | 0x42EE6A `(%esi)` | 0x42EE70 `0x14(%esi)<-0xA` | esi | 11691 |
| 0x7E38B0 | 0x42F1F2 `(%edi)` | 0x42F1F8 `0x14(%edi)<-0xA` | edi | 11761 |
| 0x7E3890 | 0x42F214 `(%edi)` | 0x42F21A `0x14(%edi)<-0xA` | edi | 11762 |

完整站点清单见 `sites.json`（3711+1556+704+180 = 6151 条）。

## 4. 自测

19 项断言，19 PASS，0 FAIL。详见 `selftest.txt`。正控 T01/T16，反控 T02/T17。

## 5. 产物清单

| 文件 | 内容 |
|---|---|
| `scan.py` | 全库 mov 站点统计与 vtable 判据 |
| `analyze.py` | 交集统计与 19 项自测 |
| `census.json` | 统计汇总、843 个 vtable 地址、2866 个 vt0 站点 |
| `sites.json` | 6151 条写入站点逐条记录 |
| `disasm.txt.gz` | objdump 原始输出（gzip，9.7 MB；解压 67 MB） |
| `selftest.txt` | 19 项断言结果 |
| `scan.stdout`, `analyze.stdout`, `scan.stderr`, `objdump.err` | 运行日志 |
| `REPORT.md` | 本报告 |

产物总大小 11 MB（上限 20 MB）。未写 `_r91/_exec/` 之外任何路径，未修改 `gamemd.exe`。
