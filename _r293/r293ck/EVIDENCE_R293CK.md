# R293CK/CL 静态本体证据 — 容器 vptr 写站点触发链与 slot2 双实现

## 0 开局问题与判据

承接 R293CJ：0x5d8730 是 vtable 0x7eed20（DynamicVectorClass<MultiplayerGameMode*>）slot2 的 Set_Capacity，0x5d8590 是 vtable 0x7eed40（VectorClass<MultiplayerGameMode>）slot2。本轮两问：

Q1：八处对全局 0xabfda0 写 0x7eed20 的站点，哪一处真正进入分配器/释放器/初始化路径？判据 H1：站点所在函数体直接调用 0x7c8e17、0x7c8b3d、0x5d86d0 或 0x5d89f0；H2：八站仅写 vptr/Capacity/Count 并调用 0x7c978a。
Q2：0x5d8730 与 0x5d8590 的差异是两种实质不同实现（H1），还是单一实现因优化/不可达分支只少写 +0x10（H2）？判据：完整指令流、ret 数、字段集、分配器调用点、vtable 归属与直接入边独立复算。

## 1 子代理交付

- #1353 hy4flash-free/exec，卡 r293ck_cardA，申请 80 轮，实跑 6 轮/4.08 分，无 OVERTIME。产物 _r293/r293ck/cardA.py（289 行）、cardA.txt（581 行）。结论 H1：0x5d604d/0x5d6181 所在函数体直接调用 0x5d89f0（0x5d609b、0x5d61cf）。
- #1354 hy4flash-free/exec，卡 r293cl_cardB，申请 80 轮，实跑 31 轮/5.42 分，无 OVERTIME（曾一次性载入 1.39M 行 TSV 被 OOM kill 137，改为流式/mmap 后成功，最终产物单脚本一次运行）。产物 _r293/r293cl/cardB.py（231 行）、cardB.txt（268 行）。结论 H1：两函数 materially different，H2 excluded。
- #1355 deepseek/audit，卡 r293cm_audit，预算 8 分钟，实跑 10 轮/11.08 分钟，记录 OVERTIME；审计输出 4000 字上限截断在 P4 中段，但给出多个 REFUTED 线索。按规则 D 由主会话逐条复算，未直接采信。

## 2 主会话独立复算

基线：insn.tsv 1392706 行 sha 3677ef4c1fca；gamemd.exe sha 73201cc02149。脚本 _r293/r293ck/lead_recalc.py 8/8 正反控 PASS，_r293/r293ck/ruleD_final.py 8/8 审计争议复算 PASS。

Q1 结果：
- 对 0xabfda0 的 29 条引用分类：立即写 9（0x7eed20 八处、0x7eed40 一处）、edi 寄存器写 8、地址装入 10（eax/ecx，非内存写）、真读 2。审计指出 8 条 reg 写源值由 0x5d5f3d/0x5d79f5/0x5d7a20/0x5d7e58 装载 0x7eed20，故 0x7eed20 语义写共 16 处；卡 A 的 eight-sites 仅是立即写口径，未宣称总数 8。
- 八个立即 0x7eed20 写点首 ret 窗调用集合：0x5d5af1/0x5d5e45/0x5d5ea5/0x5d5f01 仅 0x7c978a；0x5d604d 与 0x5d6181 所在函数体除 0x7c978a 外还有 0x5d89f0（0x5d609b、0x5d61cf）；0x5d60a0/0x5d61d4 仅有 0x7c978a。对照 0x5d5b28（0x7eed40）直接调用 0x7c8b3d。
- 0x5d89f0 完整函数 27 条、2 个 ret（0x5d8a1e、0x5d8a37），在 0x5d8a0e je 0x5d8a34 的另一路径含 0x5d8a25 call 0x7c8e17，字节 e8ed031f00。卡 A 将其按首 ret 截断为 18 条并称 init2_direct_call_targets=NONE，规则 D 复算 REFUTED；订正为 0x5d89f0 是基类版容量初始化/分配函数，0x5d609b/0x5d61cf 的调用静态可达 0x7c8e17。
- 0x7c8e17 六条 thunk（push 1 / push [esp+8] / call 0x7c9442 / pop/pop/ret），0x7c9442 十六条内层含 0x7c946e 与 0x7d06e8；0x7c8b3d 四条 thunk 到 0x7c93e8。0x7c93e8 完整 29 条、2 ret（0x7c9416、0x7c942f），含 0x7c9428 call dword ptr [0x7e127c] 释放路径；卡 A 只列到 0x7c9421 为截断，规则 D CONFIRMED_AUDIT。直接调用者：0x7c8e17 2832、0x7c9442 2、0x7c946e 1、0x7c8b3d 4498、0x7c93e8 172、0x5d86d0 1（0x5d7d08）、0x5d89f0 6。
- Q1 裁决 H1（静态候选）：0x5d604d/0x5d6181 是经 0x5d89f0 到达 0x7c8e17 的容量分配触发候选；但只能证明静态可达，不能声称运行期一定触发。其余六处立即写点未见直接到派生版分配器的路径；0x5d5b28 是 0x7eed40 对照站点，走 0x7c8b3d。

Q2 结果：
- 两函数完整体均 73 条。0x5d8730 两 ret（0x5d87d4/0x5d87dd），字段集 {+4,+8,+0xc,+0xd,+0x10}，直接 call 0x7c8e17@0x5d8752、0x7c8b3d@0x5d8799、间接 call [edx+0xc]@0x5d87be。0x5d8590 三 ret（0x5d85d2/0x5d862b/0x5d863b），字段集 {+4,+8,+0xc,+0xd}（无 +0x10/+0x14），直接 call 0x7c8e17@0x5d85b6、0x7c8b3d@0x5d8606、间接 call [edx+0xc]@0x5d8632。
- 归一化后前 21 条相同、首处分歧 0x5d873c je 对 0x5d859c jne，分类 materially different；+0x10 写 0x5d87cb 前有 0x5d87c9 jge，仅为 [esi+8] 与 [esi+0x10] 的边界钳制，不是类不可达分支。故 H2 排除。
- PE 原始字节：0x7eed1c 八 dword 286f800000895d0050855d0030875d0010815d00e0875d0040815d0060815d00；0x7eed3c 八 dword 586f8000b0885d0050855d0090855d0040865d0070865d00b0865d0060815d00。slot2 分别 0x5d8730/0x5d8590。symbols.json：0x7eed20 = ?$DynamicVectorClass@PAVMultiplayerGameMode@@，COL 0x806f28，TD 0x8307f0；0x7eed40 = ?$VectorClass@PAVMultiplayerGameMode@@，COL 0x806f58，TD 0x8307b8。
- 两种独立方法（raw E8/E9 rel32 与 TSV 操作数）对 0x5d8730/0x5d8590 直接入边均 0；正控 0x5d86d0 恰一 caller 0x5d7d08。

## 3 净结论与边界

- 首次把 0xabfda0 的八处立即 vptr 写点连接到分配路径：0x5d604d/0x5d6181 经 0x5d89f0 到 0x7c8e17；订正 0x5d89f0 的首 ret 截断误判。
- 两个 slot2 实现为独立实现，非同一实现的 +0x10 优化差异；字段集、ret 数、调用点、vtable 符号归属均不同。
- 尚未取得：运行期实际走哪条写点、0x7c8e17 返回地址与元素构造触发条件、间接调用落点。这些需要 win-main 动态取证，t628 静态轮不作动态断言。F23/F35/F24/F29 不回填、不预估。

## 4 纪律

全程只读 insn.tsv 文本与 PE 小窗口；未对整段 .text 开 detail=True；无后台孤儿取证脚本。审计 #1355 OVERTIME 与 4000 字截断如实记录，规则 D 复算脚本 8/8 PASS。四份执行卡产物反引号 0、CR 0。
