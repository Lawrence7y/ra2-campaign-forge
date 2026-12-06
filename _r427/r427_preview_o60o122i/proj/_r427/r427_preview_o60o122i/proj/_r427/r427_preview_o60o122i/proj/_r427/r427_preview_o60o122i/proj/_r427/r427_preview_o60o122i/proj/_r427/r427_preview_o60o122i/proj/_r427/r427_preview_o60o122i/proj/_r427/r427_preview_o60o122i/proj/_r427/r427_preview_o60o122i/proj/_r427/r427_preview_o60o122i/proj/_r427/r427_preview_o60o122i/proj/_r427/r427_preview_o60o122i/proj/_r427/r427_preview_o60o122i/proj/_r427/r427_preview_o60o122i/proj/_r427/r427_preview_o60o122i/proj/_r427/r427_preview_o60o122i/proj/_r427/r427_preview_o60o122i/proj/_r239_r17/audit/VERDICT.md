# R239-AUDIT 只读审计判词

目标: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
size: 4825360 bytes（期望 4825360，相符）

## 统一实现口径与裁决说明

- 本审计只读取 gamemd.exe，未改动仓库既有文件；唯一写入产物为本文件。临时脚本仅在 /tmp。
- COL 扫描在 .rdata/.data 上按 4 字节对齐逐点读：signature==0，pTypeDescriptor 指向处 +8 为 .?A 开头，CHD.signature==0，1<=numBaseClasses<=64，pBaseClassArray 在 .rdata/.data；共得到 1214 条。
- 槽位 s 为 .rdata/.data 中 DWORD(s) 等于某 COL 地址者。合法虚表按主会话的实际含义取 v=s+4，即 DWORD(v-4)==COL 且 DWORD(v) 落在 .text；若 v 不是 .text 地址，该槽不是虚表标记。
- 自有记录块严格按卡面 S 集合口径：S = 该 TD 全部 COL 地址并上其 CHD.pBaseClassArray 各槽 BCD 地址；自 q=bca-0x18 递减，q 属于 S 才继续。
- A9 的 BCD 判据：pTypeDescriptor 处 +8 为 .?A，ncont<=64，mdisp<=0x40000，pdisp==0xffffffff；另给出是否额外要求 pTD 在 .rdata/.data 的两个结果。
- A11 独立复测管线对齐 m9：primary COL -> 合法 vtable -> .text 内 mov [reg+0],v 写回点 -> 用 _r228_r17/endmap.pkl 权威指令起点回溯函数入口 -> 仅统计目标为该入口的直接 E8 调用点 -> 调用点前 <=12 条权威指令内找 push imm; call allocator 模式。

## A1 TRUE
实测: COL 1214；pTypeDescriptor 名以 .?A 开头 1214；不同 TD 954；primary COL（offset==0）的 TD 954；无 TD 有重复 primary（0）；offset 4 对齐 1214。
差异: 无。

## A2 TRUE
实测: 1214 条 COL 对应 mangled 名去重 954；TD 级共享同名组 0。COL 级有 94 个名字重复组，但均为同一 TD 的 primary/secondary COL，不构成两个 TD 共用一名。
差异: 无；需区分 COL 计数与 TD 计数。

## A3 TRUE
实测: .rdata/.data 中值为某 COL 地址的 dword 槽 1218；去重覆盖 COL 1214/1214。
差异: 无。

## A4 TRUE
实测: 1218 槽中，后继 dword 不是 .text 地址的只有 4 个，全部位于 .data: 0x876ffc、0x87700c、0x87b178、0x87b188；四者 DWORD 值均 0x800040（.?AVDropPodLocomotionClass@@ 的 ILocomotion COL），后一 dword 均 0x010000c0，前一 dword 均 0。
差异: 卡面写“218 个槽”与 A3 的 1218 及实测 1218 不符，按 1218 理解；四个特殊地址、值、后继值均逐条符合。另按卡面字面若把“虚表 v”理解为槽 s 本身且强制 DWORD(s-4)==COL，则几乎所有槽都不满足；本裁决采用主会话实际有效的 v=s+4 口径（见上）。

## A5 TRUE
实测: 其余 1214 槽的后一 dword 均落在 .text，合法虚表长度 >=1（实测长度 min=1, max=344，长度直方图 {1: 199, 2: 14, 3: 82, 4: 12, 5: 160, 6: 85, 7: 412, 8: 10, 9: 62, 10: 20, 11: 6, 12: 1, 15: 2, 16: 2, 17: 6, 18: 4, 22: 1, 23: 2, 24: 26, 25: 3, 27: 13, 28: 1, 30: 1, 31: 1, 33: 4, 34: 6, 35: 1, 36: 3, 38: 2, 39: 1, 40: 7, 41: 3, 42: 1, 44: 1, 45: 1, 46: 1, 48: 6, 49: 1, 50: 13, 51: 2, 52: 8, 53: 1, 54: 2, 55: 4, 122: 10, 123: 1, 124: 1, 125: 1, 157: 1, 161: 1, 309: 1, 322: 1, 341: 2, 343: 1, 344: 1}）。
差异: 无。

## A6 TRUE
实测: TD 954；块长直方图 {0: 236, 1: 401, 2: 214, 3: 25, 4: 66, 5: 6, 6: 1, 7: 1, 11: 1, 13: 2, 14: 1}，合计 954；停止点全部在 S 外（954/954）。
差异: 无。

## A7 TRUE
实测: 块长 0 的 TD 236，全部为单 COL（236/236）；停止点 q 为另一个 TD 的 COL 30，为自身 COL 0，非任何 COL 206。
差异: 无。

## A8 PARTIAL
实测: 206 个非 COL 停止点中，DWORD[q] 落在 .rdata/.data 且 +8 名字不以 .?A 开头的 205 个；pTD 落在 .text 的 1 个（q=0x7fa498，pTD=0x7dcdf2，字节 56 8b f1 e8 41 00 00 00，ASCII INFO$ 类文本）；+8 处确实为 .?A 的反例 0 个。名字为空/不可读的 190 个。
差异: “反例个数（+8 是合法 .?A 名）”为 0，与结论一致；但“206 个 DWORD[q] 都落在 .rdata/.data”有 1 例不成立，因此整条判 PARTIAL。

## A9 TRUE
实测: 954 个 TD 向下行走，最大长度 12（要求 pTD 在 .rdata/.data）；超过 40 条 0 个。去掉 pTD 段限制后最大长度 12，超过 40 条 0 个。
差异: 无；结论“不会失控”成立，且实测远小于 40。

## A10 TRUE
实测: 单 COL 的 TD 860；其中块长为 0 的 236。
差异: 无。

## A11 PARTIAL
实测: 954 个 TD 中，2 个找不到 primary vtable 写回点，0 个函数入口失败，941 个构造器无直接 E8 调用者，11 个构造器有 >=1 个直接 E8 调用者；这 11 个里，5 个能找到任何 push imm 字面量，5 个为单一字面量，3 个为正数单一字面量（样例含 0x8 三次，其余为 0x0 或无字面量）。
差异: 若“11”指“构造器有直接 E8 调用者的覆盖数”，独立复现为 11，口径一致；若按字面理解为“11 个都回溯出了分配大小字面量”，则实测只有 5 个产生字面量、3 个产生正数字面量，与结论措辞有差异，故判 PARTIAL。

## A12 TRUE
实测: 1214 条 COL 中被至少一个 .rdata/.data dword 槽引用的 1214/1214，完全无引用 0 条。
差异: 无。

## 总结
A1 TRUE, A2 TRUE, A3 TRUE, A4 TRUE, A5 TRUE, A6 TRUE, A7 TRUE, A8 PARTIAL, A9 TRUE, A10 TRUE, A11 PARTIAL, A12 TRUE。
