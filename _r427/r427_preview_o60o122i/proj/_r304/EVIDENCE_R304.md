# R304 静态本体证据 — 比较器三调用者守卫与 INotice 存储体直接入边

## 0 开局问题与判据

问题 A：指向 0x87c584 比较器 0x7d0f45 的三个调用点 0x7c9745、0x7daaba、0x7daae2 是否共享单一守卫来源；0x7cfbdf 到描述符构造器 0x7cfe1c 的再入是否为唯一且受单一条件控制。H1：共享守卫且再入唯一。H2：三调用者守卫互不相同，或再入有多源。判据：ret 界调用体、调用点前的最后条件分支、全 TSV 精确 rel32 目标普查、PE 字节锚点。

问题 B：六个 INotice 虚表指针写入体（0x410174、0x41017b、0x4101c2、0x4101c9、0x5be9bd、0x6cfe3c）是否存在已解码 E8/E9 直接入边。H1：至少一个体有直接入边。H2：六个体全部零直接入边，表面可达性为 fallthrough。判据：全 TSV 单遍 rel32 目标普查 + ret 界体字节 + 负控。

语料：_r281_lead/insn.tsv（1392706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000）。仅流式 TSV 与小窗 PE 读，未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 判词 |
|---|---|---|---|---|---|
| A | 1674 | work/cn:hy4flash-free | 15 轮 / 231 秒（申请 80，无 OVERTIME） | _r304/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H2 |
| B | 1675 | work/cn:hy4flash-free | 31 轮 / 281 秒（申请 80，无 OVERTIME） | _r304/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H2 |
| Audit | 1676 | work/cn:hy4flash-free | 38 轮 / 437 秒（申请 80，无 OVERTIME） | _r304/audit/{audit_r304.py,audit_out.txt} | OVERALL FAIL：仅 B2 一项数值缺陷，主会话规则 D 复算订正 |

钉卡整文件 sha256：cardA result ebb37dec600cf041、cardB result 64f2623bd31fd811、audit_out 98c7b6859f857a50。三卡面及全部交付文件 CR=0、反引号=0。

## 2 问题 A：H2 成立

全 TSV 单遍精确 rel32 普查结果：

- 到 0x7d0f45 的 E8 调用恰好 3 条：0x7c9745（e8fb770000）、0x7daaba（e88664ffff）、0x7daae2（e85e64ffff）。
- 到 0x7cfe1c 的 E8 调用恰好 1 条：0x7cfbdf（e838020000）。
- 负控 0x7d0f46、0x7cfe1d 各 0 条。

三调用者守卫互不相同：0x7c9733 jae 0x7c9772（来自 cmp eax,esi）、0x7daaa4 je 0x7daab1（来自 cmp dword ptr [edi],0）、0x7daad5 jge 0x7daad9（来自 test esi,esi）。再入守卫为 0x7cfbdd jne 0x7cfbed（来自 cmp ebx,eax 于 0x7cfbdb），调用在 fall-through 路径，ZF=1 时到达。H1 被反驳，H2 成立。PE 四锚点首字节均为 e8，按有符号 rel32 计算目标与 TSV 解码一致。仅静态字节与 CFG 证据，不推断运行期守卫真值或对象身份。

## 3 问题 B：H2 成立，含一处审计订正

单遍扫 1392706 行、71545 条 E8/E9 行；8538 个不同 rel32 目标中，六个 store 地址、三个伪控地址、四个体起点全部 0 入边。六个 ret 界体内 direct_edges_into_body 均为 0；临近 E8/E9（0x5be9b8、0x6cfe2b、0x6cfe42、0x6d0241）目标全部在体之外。六个 store 行均存在且 PE 字节前缀匹配：0x410174 c74008、0x41017b c7400c、0x4101c2 c74008、0x4101c9 c7400c、0x5be9bd c786、0x6cfe3c c707。

审计 B2 订正：card B 原称 0x5be9bd 所在体起点为 0x5be9a5，但其自身打印的首条 ROW 是 0x5be9a7；TSV 在 0x5be9a5/0x5be9a6 无解码行，0x5be9a4 是前一条 ret，故 ret 界体真正起点为 0x5be9a7。该订正不影响 H2 判词与零入边结论。审计其余 A1-A4、B1、B3、B4 全 PASS。

## 4 主会话独立复算与规则 D

- _r304/lead/lead_recompute_r304.py 单遍流式复算 **36/36 PASS**：两语料哈希、行数、四个 E8 锚点与 rel32、三比较器调用者、唯一再入、六个 store 行与 PE 字节、全部负控。
- _r304/lead/ruleD_recompute.py 规则 D **20/20 PASS**：复算审计 B2 缺陷（首行 0x5be9a7、伪起点 0x5be9a5 不存在、前一 ret 0x5be9a4），并独立核对所有关键数字与 PE bytes。
- 无动态取证、无整段 detail、无孤儿进程。门禁与 FACT_INDEX 未改。历史遗留 _r304 证据（不同问题，01:33 时间戳）已备份至 _r304_prev/，未用于本轮结论。
