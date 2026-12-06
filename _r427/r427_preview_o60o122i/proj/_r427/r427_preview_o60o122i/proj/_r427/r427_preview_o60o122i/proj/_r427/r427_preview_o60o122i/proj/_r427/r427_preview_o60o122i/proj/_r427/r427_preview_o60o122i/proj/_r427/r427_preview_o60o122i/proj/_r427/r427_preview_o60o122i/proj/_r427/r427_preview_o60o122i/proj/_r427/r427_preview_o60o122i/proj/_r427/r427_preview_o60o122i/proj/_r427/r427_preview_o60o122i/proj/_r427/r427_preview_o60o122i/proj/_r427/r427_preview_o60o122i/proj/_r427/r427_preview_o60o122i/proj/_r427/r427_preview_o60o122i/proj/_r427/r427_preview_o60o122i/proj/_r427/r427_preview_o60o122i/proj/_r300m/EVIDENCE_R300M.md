# R300M 静态本体证据 — 回调槽消费者与可变槽索引

## 0 问题与判据

问题 A：0x7d06be 写入全局 0xb782c8 后，解码语料里是否存在严格 ret 界体内把该全局装载到寄存器或栈槽、并在同一体中间接调用同一容器的配对。H1 有配对；H2 无配对。判据为精确操作数 token、严格 ret 界体、中间覆写与间接调用。

问题 B：锁助手 0x7cd9f5 与 0x7cda56 是否仅服务固定索引 9；判据为所有直接调用点、调用前最后可恢复立即数、助手体内 0x87c2a8 的索引方式。H1 存在可变索引；H2 仅固定 9。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e），ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000）。只读流式 TSV 与有界 PE 读；未启动 gamemd.exe，未对整段 .text 开启 detail 反汇编，无孤儿进程。

## 1 任务与轮次

| 卡 | 任务号 | 模型 | 实际轮次 | 交付物 | 判词 |
|---|---|---|---|---|---|
| A | 1804 | work/cn:hy4flash-free | 25 轮，12.1 分钟带 OVERTIME | _r300m/cardA/{result.txt,SUMMARY_A.md} | H2 |
| B | 1805 | work/cn:hy4flash-free | 33 轮，无 OVERTIME | _r300m/cardB/{result.txt,SUMMARY_B.md} | H1 |
| AUD | 1806 | work/cn:hy4flash-free | 37 轮，无 OVERTIME | _r300m/audit/AUDIT.md | AUDIT_FINAL PASS |

首轮执行卡 1802/1803 因本会话给出的三个正控字节预期笔误而 2/3、1/3 FAIL；主会话从 PE 和 TSV 复算真实字节后修正卡面并重派，最终以 1804/1805 为准。rule-D 主会话复算 27/27 PASS，审计结论复算 16/16 PASS（首次主会话复算因未完全按审计脚本还原自哈希占位行导致一项 FAIL，订正后 PASS）。

## 2 问题 A：无同体物化加间接调用配对，H2

精确操作数 token 命中 4 条：7d06ca（读 esi）、7d06d2（写全局）、7d06e2（读 eax）、7d06e8（读 eax）。7d06ca 所在严格体 [7d0681,7d06e1] 内 7d06e0 pop esi 覆盖容器；7d06e2 所在严格体 [7d06e2,7d06e7] 内只有读与 ret；7d06f5 call eax 位于 7d06ff ret 之后的另一严格体 [7d06e8,7d06ff]，不构成同一体配对。故 H1 pairings=0，判 H2。该结论只描述静态解码结构，不声称运行期不可达。

PE 正控 0x7d06ca=8b35c882b700、0x7d06d2=a3c882b700，TSV 前缀一致；伪地址 0xb782c9 精确 token 命中为零。引证地址 57 个，PE 匹配 57，失配 0。result.txt sha256=ee9644a88b03f75d439f54d8645fe393ad2fc32332495d601f67945cb7c8337b。

## 3 问题 B：锁助手使用可变槽索引，H1

助手严格体：0x7cd9f5 到 0x7cda55 共 38 行，0x7cda56 到 0x7cda6a 共 7 行。0x7cd9fc 为 cmp dword ptr [eax*4+0x87c2a8],0，0x7cda04 为 lea esi,[eax*4+0x87c2a8]，0x7cda5c 为 push dword ptr [eax*4+0x87c2a8]，明确以调用方 eax 作索引。

全语料直达调用 126 处：前接最后立即数 9 为 15，非 9 为 104，无可恢复立即数 7。示例：0x7c8a91 push 0x1b 后 0x7c8a99 call 0x7cd9f5；0x7c8d8e push 0x13 后 0x7c8d90 call 0x7cd9f5；0x7cb3f9 mov eax,[esp+4]，0x7cb412 add eax,0x1c，0x7cb415 push eax 后 0x7cb416 call 0x7cd9f5。判定 H1，不推断运行时索引值。

PE 正控 0x7cd991=bea8c28700、0x7cda5c=ff3485a8c28700，TSV 前缀一致；伪目标 0x7cd9f6 直达调用为零。引证地址 1472 个，PE 匹配 1472，失配 0。result.txt sha256=7c3f19904607a7d085a3cb2ca73e635538d89ef1a0b671ac24618959b96dd9b8。

## 4 审计与主会话复算

审计 1806 的 16 项检查全部 PASS，AUDIT.md sha256=17dacdb970fcc916864ddeea4b1098cd69b303e2b62dc4f26f2ac12dce528c8f。主会话脚本 _r300m/lead/lead_recompute.py 独立复算输入哈希、六个 PE 与 TSV 字节锚点、token 命中、126 直达调用、伪控、文件 CR 与判词共 27/27 PASS；_r300m/lead/lead_audit_recompute.py 对审计 A4、B4、A5、B5、C1、C2 与审计文件自身复算 16/16 PASS。所有审计结论已由主会话复算后才采信。

## 5 写入与边界

R14_COMMON §2.545、台账 §1595、LEAD_LOCK AV-298、STATUS_BOARD R300M 已按 wx 独占备份、旧 sha256 与 CR 断言、一次性写入与回读校验追加。门禁与 FACT_INDEX 未改；未启动 gamemd.exe；无整段 detail；无孤儿进程。
