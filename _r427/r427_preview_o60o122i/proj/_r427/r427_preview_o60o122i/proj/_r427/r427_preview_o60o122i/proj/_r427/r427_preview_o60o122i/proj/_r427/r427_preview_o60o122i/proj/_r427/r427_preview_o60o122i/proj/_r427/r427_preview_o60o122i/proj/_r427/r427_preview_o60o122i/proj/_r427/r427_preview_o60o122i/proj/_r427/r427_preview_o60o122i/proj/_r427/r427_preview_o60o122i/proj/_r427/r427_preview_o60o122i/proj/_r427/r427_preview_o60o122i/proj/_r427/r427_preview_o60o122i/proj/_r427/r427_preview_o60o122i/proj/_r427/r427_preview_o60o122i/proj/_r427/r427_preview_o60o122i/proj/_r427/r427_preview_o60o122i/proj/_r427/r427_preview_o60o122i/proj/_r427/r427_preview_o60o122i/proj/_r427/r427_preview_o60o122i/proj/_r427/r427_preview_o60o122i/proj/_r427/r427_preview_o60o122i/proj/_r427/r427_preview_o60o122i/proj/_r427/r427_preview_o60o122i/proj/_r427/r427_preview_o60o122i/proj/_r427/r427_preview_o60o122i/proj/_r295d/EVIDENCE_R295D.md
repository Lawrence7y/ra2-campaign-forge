# R295D 证据与裁决（2026-12-03）

## 基准与来源
- 轮次 R295（当前轮 295，上轮 294 已完成），MAX_SUBAGENTS=3（由 harness-mem-budget 实测 1808.6MB 上限 3）。
- 来源：_r281_lead/insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e；ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；out/reverse/symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。
- ImageBase=0x400000；PE 节表 .text RVA=0x1000/VS=0x3df38d、.rdata RVA=0x3e1000/VS=0x30074、.data RVA=0x412000/VS=0x367be4/RS=0x6c000、.rsrc RVA=0x77a000/VS=0x18128、.detour RVA=0x793000/VS=0x2718。
- 未启动游戏，全部静态证据；未做动态取证。

## 待回答游戏代码问题与判据
Q1 三初始化体（0x5c5a30/0x477be0/0x5c5a80）的首 ret 与第二 ret 分别由哪条分支条件与指令序列区分，三体是否同一函数族的 vt 特化？判据：从 insn.tsv 逐条重构 je 目标与两个 ret 前置条件，并把地址/vt/绝对 call 归一化后做逐条三元组对比；差异零为同族（H1），否则异源（H2）。
Q2 工厂 0x5d82b0 的分配对象是否经静态绝对写进入全局容器，并由注册器 0x5d7ce0 消费？判据：工厂窗内 mov [绝对地址],reg 集合、全局反向引用、注册器窗全局引用与 PE 映射；有静态写且注册器读同址为 H1，无静态写为 H2 侧。

## 卡 A（free #1396，26 轮/238 秒，无 OVERTIME）
产物：_r295d/a/cardA.py sha256=3d924be9a2bc62e1065ee556db477486beebdbe022635484800e728807a43791；_r295d/a/cardA.txt sha256=0808f0031f2ceea5c2ed3d5faf12b6fa547cdd292740ceb6c93ab93825294f4f（171 行，CR=0，反引号=0）。

A1（Q1 闭合，H1）三体入口到第二 ret 各 27 条指令。首 ret 0x5c5a5e/0x477c0e/0x5c5aae 的前置条件相同：[esp+4]!=0 且 [esp+0xc]!=0，两条 je 均不跳，直接 mov [esi+4],ecx 后返回。第二 ret 0x5c5a77/0x477c27/0x5c5ac7 有两条汇合路径：路径 A [esp+4]==0 由首条 je 直跳公共尾；路径 B [esp+4]!=0 且 [esp+0xc]==0 由第二条 je 进入分配块，执行 shl eax,2 / push eax / call 0x7c8e17 / add esp,4 / mov [esi+4],eax / mov byte [esi+0xd],1 后落入公共尾。区分返回路径的是第二条 je（0x5c5a56/0x477c06/0x5c5aa6）及其后五条分配链。

A2 三体归一化后各 27 条，差异三元组 0；原始字节差异仅 vt 立即数（0x7ee390/0x7e4db8/0x7ee3b0）与 call disp32（3 体各异入口）。裁决 H1：同一函数族的三份 vt 特化。

A3 分配尺寸链三体各 5 条，尺寸 = 4*[esp+4]；PE 原始字节按 ImageBase 0x400000 逐条一致 27/27 × 3。

A4 卡面 T6 自测瑕疵已由子代理公开订正：0x5c5a4e 是 je（目标 0x5c5a74），实际 vt 写在 0x5c5a48。正/反控 10/10 PASS。

## 卡 B（free #1397，16 轮/212 秒，无 OVERTIME）
产物：_r295d/b/cardB.py sha256=939a40c7d1f349a6846e259235a7f0bcfc3c81dc8689978815c4772160736976；_r295d/b/cardB.txt sha256=d359905dae569a74fa39acdbe85cbd05316055076b4188879692d1ed89e42f32（LF，CR=0，反引号=0）。

B1（Q2 闭合，H2 侧）工厂 0x5d82b0 入口到首 ret 0x5d82e6 共 20 条，唯一 push 立即数 0x344，call 集合 {0x7c8e17, 0x5c1470}，无 mov [绝对地址],reg 写。分配指针 eax 在 0x5d82df 转 ecx 作为 0x5c1470 的 this。因此工厂对象没有静态绝对写进入全局槽的证据。

B2 注册器窗 0x5d7ce0..0x5d8200 共 456 条指令，15 个不同全局地址（按句法分类的引用计数与卡 B 一致）；0xabfd70 读写各 3、0xabfda0 写 2、0xabfda4 写 2 读 1、0xabfdb0 写 2 比较读 2、0xabfdb4 写 2。这些是注册器自身消费的全局组，与工厂返回值之间无静态写链。

B3 入边：全 insn.tsv 直接 E8/E9 到 0x5d7ce0 唯一命中 0x52caf6（e8e5b10a00）；到 0x5d82b0 与 0x52c9c4 均零命中。零命中限定为 E8/E9 直调，不外推为无引用（0x52c9c4 有 0x52c963 jne 条件分支）。

B4（主会话订正）卡 B 把 0xabfdxx 组标为 UNMAPPABLE，措辞不精确：这八个地址 RVA=0x6bfd70..0x6bfdb4 落在 .data 虚拟区 [0x412000,0x779be4) 内，是 BSS 型全局，无文件字节（delta=0x2add70..0x2addb4 >= RawSize 0x6c000），不是节外不可映射。0x830bcc..0x830c00 与 0x5d5b20 可映射且有原始字节。方向上是把可寻址说成不可寻址，与安全侧相反，但须订正。

## 跨家族审计（deepseek #1398，30 轮/603 秒，[OVERTIME 10.05' > 8']）
产物：_r295d/audit/audit.txt sha256=bf1f04b27004181a7bf36a2c40a5296cab8590c13de4b5707ce54424aa231460（204 行）；_r295d/audit/verify.py sha256=64a4f4d2d81d6cc1bf87c9e13a3ff6e4a5df11b0da3045136a556879360fb801。
审计 P1/P2/P3/P4/P5/P7/P8/P9 全 PASS；P6 映射子结论 REFUTED（与 B4 主会话独立发现一致）。审计员另指出两卡 SELFTEST 只验证命中已知行，不构成独立证明；四交付文件与三来源 sha256 审计前后一致，无越权改动。

## 主会话复算（规则 D）
脚本 _r295d/lead/lead_recalc.py，输出 _r295d/lead/lead_recalc.txt，68/68 PASS，EXIT=0。覆盖：三体指令数/ret/je/vt/调用目标、归一化差异数、正反控、PE 字节 27/27 ×3；工厂 20 条/唯一 0x344/调用集/全局写空集；注册器 456 条/15 全局/四个重点地址计数/句法分类；PE 虚拟区与 virtual-only 判定；三条目标入边；四交付文件反引号与 CR 计数；三来源 sha256。审计 P6 REFUTED 由主会话独立复算确认，不直接采信审计结论。

## 门禁与写入
check_disc.py exit 1、2 FAIL：C16 348/350 缺 12/12 字节、C16b 26 unpinned（ids 416..423 等）；C11 十二个 claims-none id（3/4/11/12/13/14/15/17/22/26/27/28），ok=0/fail=0/frozen=12/claims-none=19；C18 vacuity 结构性零。C19/C20 绿，V657 未回退。F23/F35 禁止预估回填。本轮未修改 FIRST/edict/FACT_INDEX 正文。

## 未取得与边界
工厂上层注册链为静态零直调、全局容器运行期值、注册器消费对象的运行期身份、0xabfdxx BSS 全局的运行期内容留 win-main 动态派单；t628 静态轮不自行做动态取证。严禁元审计待办：harness/server.py/re_guardian.py/re-tool 源码、历史取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。已判死线继续禁投：具名池、无名池、D2、D4、静态④、动态④、证据指针 791 行、D-48 攻②-b。
