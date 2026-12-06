# R331-AUD 独立审计结论

角色：R17 子代理（auditor，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free）。

## 轮次

- requested_turns: 80
- actual_harness_turns: 本 harness 未暴露累计 turn 计数；不可核验。
- OVERTIME: 无法判定（无 turn 计数器），审计在请求预算内完成。

## 方法与控制

- 单次流式扫描 _r281_lead/insn.tsv（1,392,706 物理行），无整表常驻。
- PE 仅读取 0x400 字节头部与每个锚点 4 字节。
- 未启动 gamemd.exe，未做 Win32/DirectDraw 注入，未使用 whole-text detail disassembly。
- 产物 LF-only，CR=0，反引号=0。
- corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e（匹配）。
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（匹配）。
- parse failures: 0；TSV CR 行: 0；地址单调: True。

执行方交付物卫生（审计时实测）：cardA/result.txt、cardA/SUMMARY_A.md、cardA/evidence.py、cardB/result.txt、cardB/SUMMARY_B.md、cardB/evidence.py 均 CR=0、反引号=0。cardA/result.txt 由审计前补跑其自带 evidence.py 生成；未修改执行方脚本。

## 判定表

| Claim | Verdict | 核心证据 |
|---|---|---|
| C1 | AGREE | corpus/PE 哈希匹配，1392706 行，parse failures 0，交付文件 LF-only 且反引号 0。 |
| A1 | AGREE | 0x7d140b: 前 ret 0x7d140a、后 ret 0x7d1471、37 行；0x7c9430: 前 ret 0x7c942f、后 ret 0x7c9441、5 行。 |
| A2 | AGREE | Card A 全量体转储与语料逐行一致：37/37 与 5/5。 |
| A3 | AGREE | 两个严格体内 vptr-like 写均为 0；0x7d140b 的 [esi] 写与 [esi+4] 字段写与 Card A 列表一致。 |
| A4 | AGREE |体内直接/间接调用 3/5 与 1/0；全语料直接调用点 18 与 54，地址集合逐项一致。 |
| A5 | AGREE | 0x7d140b 尾部 mov eax, esi @0x7d146d；0x7c9430 无显式 eax 写，尾部 call→pop→pop→ret。 |
| A6 | AGREE | 9 个 PE 锚点的 RVA、文件偏移、raw32、dword0 与 Card A 一致，image base 0x400000。 |
| B1 | AGREE | 0x7dc703: 前 ret 0x7dc6f9、后 ret 0x7dc72b、26 行；0x7cd904: 前 ret 0x7cd80e、后 ret 0x7cd90b、80 行。 |
| B2 | AGREE | 两调用点后均紧跟 pop ecx/pop ecx（0x7dc708/709、0x7cd909/90a），调用后 eax 使用均为 0。 |
| B3 | AGREE | 两调用者严格体内 field-0x50 命中均 0；owner 正对照各 2 条已独立复算。 |
| B4 | AGREE | 0x7cd904 写 6/6/1、调用后 0；0x7dc703 写 0/0/0、调用后直接调用 0x7cbded 与 0x7dcd9c。 |
| B5 | AGREE | 8 个 PE 锚点的 RVA、文件偏移、raw32、dword0 与 Card B 一致。 |
| V1 | AGREE | Card A H2 且明确不把 H1 归给目标自身；Card B H1 仅限静态同构消费且有 no-runtime 声明；无运行期/构造越界。 |

最终计数：AGREE 13，DISAGREE 0，UNSUPPORTED 0。

## PE 锚点

Card A 9 锚点（raw32）：

- 0x7c9430 ff35c482, 0x7c9436 ff742408, 0x7c943a e8030000, 0x7c9441 c3837c24
- 0x7d140b 5657ff15, 0x7d141b ff15b812, 0x7d1421 8bf085f6, 0x7d146d 8bc65f5e, 0x7d1471 c3a1a8c7

Card B 8 锚点（raw32）：

- 0x7dc703 e80883ff, 0x7dc708 59596a03, 0x7cd904 e8e77f00, 0x7cd909 5959c38b
- 0x7dc6f9 c36a0ae8, 0x7dc72b c2040055, 0x7cd80e c3558bec, 0x7cd90b c38b65e8

所有锚点均位于 .text，RVA = VA - 0x400000，文件偏移 = 0x1000 + RVA，与执行方给出的十六进制/十进制偏移一致。

## 边界与非结论

- 0x7d140b 自身体无 vptr-like 写；0x87cb20 的 vptr-like 写在被调用者 0x7d13f8 的 0x7d13fc，不能升级为 0x7d140b 自身的构造函数结论。
- Card B 的 H1 仅表示两个调用者紧邻调用后的同构 pop ecx/pop ecx 消费模式；不推断运行期对象身份或构造语义。
- 任何无法由语料或 PE 判定的运行期问题均按 UNSUPPORTED 处理；本轮 13 项均可静态判定。

产物：_r331/audit/evidence.py、_r331/audit/result.txt、_r331/audit/AUDIT.md。
