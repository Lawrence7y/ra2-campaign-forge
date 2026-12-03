# R295（本轮）静态本体证据：0x7ee350 虚表族与容器族扩展

## 问题与判据

本轮两个游戏代码问题，均静态、全在本地，未启动 gamemd.exe。

Q1（虚表族）：`0x7ee350`（slot0 为析构器 `0x5c5990`）是否为独立 sibling 虚表，还是 `0x7ee3b0` 的别名视图。判据：24 槽向量相等数、slot0 身份、各自立即写回点集合。H1=别名视图（槽共享、写点互换）；H2=独立 sibling（槽向量大部分不同、各有独立写点）。

Q2（容器族与回调）：`0x5d7e50` / `0x5d7590` 是否属于已证四全局容器生命周期族，以及 `0x5d5b20` 是真实函数入口还是数据指针。判据：四全局写簇（0xabfda0/a4/b0/b4）齐全 + 至少一条直接 E8 入边 + ret 终止；回调值须为 .text VA、字节与 PE 匹配、有 ret、零 .rdata dword、以 push 立即数注册。H1=伪入口且回调为数据；H2=真入口且回调为函数。

## 基线哈希

- PE `ra2bench/gamemd.exe` SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Corpus `_r281_lead/insn.tsv` SHA256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`，1,392,706 行

## Q1 结论：H2 成立（独立 sibling vtable）

- `0x7ee350` 24 dwords slot0=`0x005c5990`；`0x7ee3b0` slot0=`0x005c5940`。两向量仅 2/24 槽相等（偏移 +0x04 与 +0x18，值分别 `0x5c55f0` 与 `0x5c5120`），其余 22 槽不同。
- 立即写回点：`0x7ee350` 恰好 1 处 `0x5c1530`（c70650e37e00 写 [esi]）；`0x7ee3b0` 恰好 4 处 `0x5c16e9/0x5c5946/0x5c5996/0x5c5a98`（c706b0e37e00）。
- PE 字面量 dword `0x005c5990` 在 .rdata 仅 1 处 VA `0x7ee350`，.text 0 处。
- 正控：`0x5c5990` 起 24 条 corpus 指令与 PE 字节 24/24 匹配，末址 `0x5c59d6`。反控：伪造 VA `0x12345678` PE dword 0、corpus 行 0；伪造虚表基 `0x7ee000` 立即写点 0。
- H1 否证（slot0 不同、写点集合不同）；H2 成立。不推断运行期对象身份。

## Q2 结论：H2 成立（两候选皆真入口，回调为 .text 函数）

- `0x5d7e50`：边界起点 `0x5d7e4a`，首 ret `0x5d7f1e`，62 条指令；四全局写簇 4/4（0xabfda0 @ 0x5d7e94/0x5d7ee8、0xabfda4 @ 0x5d7e75/0x5d7ec9、0xabfdb0 @ 0x5d7ea0/0x5d7ef4、0xabfdb4 @ 0x5d7e9a/0x5d7eee），直接 E8 入边 1（caller `0x6be0eb`），E9 伪边 0。
- `0x5d7590`：边界起点 `0x5d7589`，首 ret `0x5d7cc8`，479 条指令；四全局写簇 4/4，直接 E8 入边 6（前几 caller `0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a`），E9 伪边 0。
- `0x5d5b20`：`.text` VA；起 32 条 corpus 指令与 PE 字节一致；精确入口 `0x5d5b20` 经 16 条到 ret `0x5d5b5a`；首条为 `mov eax,[0xabfda4]`（a1a4fdab00），`+0x5` 处 push ebx（紧凑 prologue，非首条标准 prologue）；直接 E8/E9 入边 0，`.rdata` dword 0，`.text` push 立即数 17 处。
- 注册点：`0x5d7d0d push 0x5d5b20` 喂给 `0x5d7d12 call 0x7c978a`（与 `0x5d7d08 call 0x5d86d0` 分离），证实回调语义而非普通入口调用。
- 正控：`0x5d5ac0` 四全局写簇 4/4 且有直接入边。反控：`0x5d7000` 函数窗四全局引用 0；伪造 VA `0x12345678` corpus 行 0、PE dword 0。

## 子代理与主会话复算

- free 执行卡 #1416（S1056，hy4flash-free/exec）24 轮 229 秒无 OVERTIME，交付 `_r295/new295/a/cardA.py` 与 `cardA.txt`，结论 H2；主会话独立脚本 `_r295/new295/lead/lead_recalc_A.py` 17/17 PASS。
- free 执行卡 #1417（S1057，hy4flash-free/exec）10 轮 300 秒无 OVERTIME，交付 `_r295/new295/b/cardB.py` 与 `cardB.txt`，结论 H2；主会话独立脚本 `_r295/new295/lead/lead_recalc_B.py` 25/25 PASS。
- 跨家族审计卡 #1418（S1058，deepseek/audit）51 轮 751 秒 error_max_turns（OVERTIME 4.52 分，任务标 failed、未自写 AUDIT_R295.md），但交付 `_r295/new295/audit/audit.py` 与 `audit.txt`，9/9 PASS（A1-A4、B1-B5）、自测 0 失败；主会话已用独立脚本复算全部 9 项底层数字（槽向量、写点、字节匹配、四全局簇、入边、回调结构、push 归属），与审计结论一致（规则 D）。
- 门禁 `check_disc.py` 现态 exit 1、2 FAIL（C16 348/350、C16b 30 unpinned），本轮不回填；FACT_INDEX V657 不回退。运行期对象身份、容器值、动态落点留 win-main。无游戏启动、无孤儿进程。
