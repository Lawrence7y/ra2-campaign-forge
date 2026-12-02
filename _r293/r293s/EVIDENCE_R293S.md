# R293S 静态本体取证报告：三处 +0x38 vptr 形态站点

## 待回答的两问与判据

问一：0x490556、0x5d7f56、0x5f1966 三处严格 +0x38 vptr 形态站点的函数边界、seed 寄存器来源、调用方是什么？
判据：最近 ret 加对齐 nop 定入口、首 ret 与指令数、TSV 与原始 E8 双证调用方、逐指令回溯 seed 寄存器。

问二：这些站点的 pointee 能否静态锁定 RTTI 类？
判据：函数体内 vtable_va 立即数存储与 symbols.json 对照，以及该存储是否写到被 +0x38 解引用的同一对象。

结论：四处严格形态站点（含参考点 0x5d5d59）共享同一解引用代码形态；只有 0x5d7f56 与 0x5d5d59 所在函数内含可识别 vtable 立即数（0x7eed60 MultiplayerGameMode 与 0x7eee54 VectorClass<MultiplayerTeam>），而 0x490556 与 0x5f1966 的对象指针来自函数入口 this（esi←ecx），静态字节不可定类。0x7eee54 装在 this+8 成员子对象，不绑定 +0x38 宿主类。跨家族审计确认全部核心断言并额外指出“四处”完全取决于位移钉死在 0x38：放开位移后同形态大量出现。

## 基础不变量（实测）

EXE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；image base 0x400000；5 段；insn.tsv 1392706 行且严格升序；symbols.json 988 类、954 个不同 vtable_va。

## 严格形态与函数边界

| 站点 | 三指令字节 | 第 2 条 | 函数入口 | 首 ret | 指令数 | seed |
|---|---|---|---|---|---|---|
| 0x490556 | 8b4e38 3bcf 7406 | cmp ecx,edi | 0x490490 | 0x490b8a | 630 | mov esi,ecx @ 0x490491 |
| 0x5d5d59（参考） | 8b4e38 3bcb 7406 | cmp ecx,ebx | 0x5d5d20 | 0x5d5dad | 55 | mov esi,ecx @ 0x5d5d21 |
| 0x5d7f56 | 8b4e38 85c9 7406 | test ecx,ecx | 0x5d7f20 | 0x5d7fc7 | 60 | mov esi,ecx @ 0x5d7f21 |
| 0x5f1966 | 8b4e38 3bcf 7409 | cmp ecx,edi | 0x5f1960 | 0x5f19b9 | 37 | mov esi,ecx @ 0x5f1961 |

四点后继均在八指令窗口内出现 [reg] 解引用与 ff /2 间接调用，形态一致。函数入口由最近前置 ret 与随后纯 nop 填充确定；0x490490 前置 ret 0x490488 加 7 nop，0x5d7f20 前置 ret 0x5d7f1e 加 1 nop，0x5f1960 前置 ret 0x5f1953 加 12 nop，0x5d5d20 前置 ret 0x5d5d1d 无 nop。

负控：对 ret 操作码做无界原始字节回扫会在 0x5d5d3d 命中 3bcb 的第二字节 cb，误报入口 0x5d5d3e；必须以指令边界/TSV ret 集合为准。主会话已复算确认 0x5d5d3c 字节为 3bcb。

## vtable 立即数与类身份

| 站点 | 所在函数 | vtable 立即数存储 | symbols 类 | disp0 写对象 |
|---|---|---|---|---|
| 0x490556 | 0x490490 | 无 | 无 | 无 |
| 0x5d7f56 | 0x5d7f20 | 0x5d7f26 c70660ed7e00 | 007EED60 MultiplayerGameMode | [esi] |
| 同上 | 0x5d7f20 | 0x5d7f86 c70754ee7e00 | 007EEE54 VectorClass<MultiplayerTeam> | [edi] = this+8 子对象 |
| 0x5f1966 | 0x5f1960 | 无 | 无 | 无 |
| 0x5d5d59（参考） | 0x5d5d20 | 0x5d5d29 c70660ed7e00 | 007EED60 MultiplayerGameMode | [esi] |
| 同上 | 0x5d5d20 | 0x5d5d89 c70754ee7e00 | 007EEE54 VectorClass<MultiplayerTeam> | [edi] = this+8 子对象 |

Cardinality：0x5d7f20 与 0x5d5d20 各含 2 处 vtable 立即数写，0x490490 与 0x5f1960 各 0 处。0x7eee54 的 edi 在此前由 lea edi,[esi+8]（0x5d7f4e / 0x5d5d51）建立，因此该 vtable 属于成员子对象，不构成 +0x38 宿主类归属证据。可静态支持的是 0x7eed60 写到 this[0]；但 0x5d7f20 无静态调用方，不能断言运行期实例身份。

## 调用方双证

| 函数入口 | TSV call 数 | 原始 .text E8 数 | 来源 |
|---|---|---|---|
| 0x490490 | 3 | 3 | 0x49040a, 0x4911df, 0x49121a |
| 0x5d7f20 | 0 | 0 | 无 |
| 0x5f1960 | 6 | 6 | 0x5f0227, 0x5f1673, 0x5f16b0, 0x5f1bab, 0x5f3673, 0x5f36b0 |
| 0x5d5d20 | 7 | 7 | 0x5c0fe9, 0x5c179a, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549 |

两法在计数与地址集合上完全一致。负控：错误入口 0x100000 的 TSV call 与原始 E8 命中均为 0。

## 子代理、审计与订正

task 1190 hy4flash-free/exec 申请 80 实跑 45 轮无 OVERTIME，cardA.txt 23 PASS/0 FAIL；task 1191 hy4flash-free/exec 申请 80 实跑 41 轮无 OVERTIME，cardB.txt 30 PASS/0 FAIL。Card A 存在两个缺陷：vtable_va 键保留前导零而 TSV 操作数为无前导零，导致其 E5 漏报 0x7eed60/0x7eee54；TARGETS 只列入三站点不含参考站点 0x5d5d20，导致 disp0 存储覆盖不全；其 .py 还含 1 个反引号。Card B 正确识别 0x7eed60 并如实记录调度卡示例负控窗口 0x5d8713..0x5d872a 实际含 0x7eed20 写入。

审计 task 1192 deepseek/audit 申请 50 实跑 33 轮标 OVERTIME（11.4 分钟对 8 分钟预算），audit.txt 372 行、120 PASS/0 FAIL、C1..C7 全部 CONFIRMED。主会话先写 lead_recalc.py 独立复算 54 PASS/0 FAIL，再复算审计额外发现：AF2 的程度数字需修正——审计用其自身口径报告 125 处放宽形态、0x4904a6..0x4908c8 连续段称 40 处；主会话按相同三指令加间接调用口径测得放宽形态 158 处、该连续段 57 处、其中位移恰为 0x38 的仍恰为 4 处。结论一致：“四处”是位移钉死在 0x38 的结果，不是形态稀有。AF3 与 AF5 均复算成立：0x7eee54 经 this+8 写入；0x5d5d3d 的 cb 是 3bcb 的第二字节，会造成假入口 0x5d5d3e。

## 排除与未决

排除：三处站点共享单一 RTTI 类（0x490556/0x5f1966 无 vtable 立即数，seed 来自 this）；0x7eee54 属于 +0x38 宿主类（它写 this+8 子对象）；以原始字节无界回扫 ret 可作为入口判据（0x5d5d3e 假入口）。

未决（须 win-main）：0x5d7f20 的运行期调用者与实例身份；0x490490/0x5f1960 中 this 的运行期动态类型；+0x38 pointee 的运行期值；0x4904a6..0x4908c8 展开清理循环的逐字段语义。

证据目录：_r293/r293s/cardA、_r293/r293s/cardB、_r293/r293s/audit。
