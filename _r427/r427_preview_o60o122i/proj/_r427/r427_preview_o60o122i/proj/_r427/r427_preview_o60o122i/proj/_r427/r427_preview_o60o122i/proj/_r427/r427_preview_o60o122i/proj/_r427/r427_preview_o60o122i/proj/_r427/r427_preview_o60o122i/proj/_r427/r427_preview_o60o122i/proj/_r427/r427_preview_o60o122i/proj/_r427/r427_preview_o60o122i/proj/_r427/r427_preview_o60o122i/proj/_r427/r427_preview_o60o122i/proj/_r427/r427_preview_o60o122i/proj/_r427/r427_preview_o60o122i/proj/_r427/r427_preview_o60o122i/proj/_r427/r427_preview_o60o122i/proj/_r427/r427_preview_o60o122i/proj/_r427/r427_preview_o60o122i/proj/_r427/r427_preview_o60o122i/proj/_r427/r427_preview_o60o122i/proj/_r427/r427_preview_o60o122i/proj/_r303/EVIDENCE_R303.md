# R303 静态本体证据 — setter 调用面、描述符体消费与审计订正

## 0 开局问题与判据

承接 R302 未取得项。

问题 A：0x7cf768 的 0x3f8 受限 setter 与 0x7d0f45 的比较器是否共享立即调用者？H1 为共享；H2 为调用者集合不相交、guard 独立。判据：全 TSV 解码直接 call 的目标是否落入两函数真实范围，以及每处 call_site 的所属函数。

问题 B：0x7cfe1c 构造的描述符是否在同函数内消费字段 0/4/0xc？H1 为写后同函数读；H2 为只写不读、通过 eax=esi 交出。判据：窗口内这些偏移在写地址之后的读取指令，以及 ret 前的返回值来源。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）。全轮仅流式 TSV 与小窗 PE 读；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 结论 |
|---|---|---|---|---|---|
| A | 1525 | work/cn:hy4flash-free | 24 轮 / 271 秒（申请 80，无 OVERTIME） | _r303/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H2；PE 引用 34/34；3/3 控制 |
| B | 1526 | work/cn:hy4flash-free | 31 轮 / 221 秒（申请 80，无 OVERTIME） | _r303/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H2；PE 引用 54/54；4/4 控制 |
| Audit | 1527 | work/cn:deepseek-v4.1-flash | 56/50 轮 / 536 秒（[OVERTIME] 8.93 分对 8.0 分预算，truncated_at_max_turns） | _r303/audit/{audit.py,AUDIT.md} | AUDIT_FINAL PARTIAL：14/15 PASS，1 FAIL（A2-range 标签） |

轮次由 wait_subagents 回收并写入本节；审计员超限事实如实记录，不掩饰。审计最终产物 AUDIT.md 20,018 B / sha256 d28ab6249bd18617…，audit.py 45,633 B / sha256 a24225e270447da9…；早期读取时抓到 18,019 B 的中间版本，最终以 20,018 B 版本为准。

## 2 问题 A：调用者集合不相交，H2 成立

PE 小窗回读确认 setter 函数的真实边界：

- 0x7cf76c = 3df8030000，cmp eax,0x3f8；0x7cf771 = 7603，jbe 至 0x7cf776。
- 0x7cf773 = 33c0，xor eax,eax；0x7cf775 = c3，失败分支的提前退出 ret。
- 0x7cf776 = 6a01，push 1；0x7cf778 = a384c58700，mov [0x87c584],eax；0x7cf77e = c3，真实函数结尾。
- 0x7d0f45 = 55 push ebp 入口；0x7d0f9a = 3b3584c58700 比较读；0x7d0fa0 = 7742 分支；首 ret 0x7d107c。

审计员指出卡 A 的 setter_real_range 标签 0x7cf768-0x7cf775 截断在提前退出 ret 处，不包含 0x7cf778 存储与 0x7cf77e 真实结尾。主会话按 PE 字节复算确认该标签错误，订正为 0x7cf768-0x7cf77e。该订正不改变 H2 判词。

修正边界后，全 TSV 68245 条 call 中落入两函数真实范围的直接调用共 3 条，全部目标 0x7d0f45：0x7c9745（e8fb770000）、0x7daaba（e88664ffff）、0x7daae2（e85e64ffff）。落入 setter 真实范围 0x7cf768-0x7cf77e 的直接调用为 0 条；shared caller 为 0。卡面宽范围 0x7cf768-0x7cf84f 的 10 条命中中，7 条目标落在 setter 首 ret 之后的其他函数（0x7cf77f/0x7cf7bd/0x7cf7e8），已按 card_range_only 单列。间接 call dword ptr 的动态落点不在本轮静态口径内。H2 确认，H1 被反驳。

## 3 问题 B：描述符字段写而不读，H2 成立

0x7cfe1c 至 0x7cfecc 的 53 条指令窗口内，字段写入为：

- 0x7cfe9a = 89460c，mov [esi+0xc],eax
- 0x7cfeb7 = 893e，mov [esi],edi
- 0x7cfeb9 = 897e04，mov [esi+4],edi

这三个偏移在各自写地址之后于窗口内均无读取。窗口内的实际 descriptor 读仅涉及其他偏移：0x7cfe80 与 0x7cfe9f 的 [esi+0x10]、0x7cfeb3 的 [esi+8]、0x7cfec2 的 [esi+0x10]。0x7cfec8 = 8bc6，mov eax,esi 把描述符指针作为返回值交出，0x7cfecc = c3 返回。全局字面引用计数 0xb78b94=16、0xb78b98=13；窗口外对 0x7cfe1c 的直接调用 1 条，在 0x7cfbdf。H2 确认，H1 被反驳。

边界：证据只说明这三个字段在该函数窗口内无写后读，不证明运行期无其他消费者；全局引用与再入调用已如实列出，不推断对象身份或分配器结果。

## 4 主会话独立复算与规则 D

- _r303/lead/lead_recompute.py：单次流式读取 TSV，22/22 PASS，含 14 项 PE 字节锚点、TSV 行数、伪地址负控、TSV/PE 窗口字节一致性与两语料 sha256。输出 _r303/lead/lead_recompute_stdout.txt。
- _r303/lead/audit_recompute.py：按规则 D 对审计员 15 个标签逐条独立复算，并加 A2-range 订正的 PE 字节与调用集合检查，34/34 PASS。输出 _r303/lead/audit_recompute_stdout.txt。
- 审计 14 个常规标签全部由主会话复算确认。唯一 FAIL 标签 A2-range 亦由主会话 PE 字节复算确认成立：0x7cf775 是被 jbe 跳过的提前退出 ret，卡 A 的范围标签确实错误；订正后 H2 判词不变。
- 正控：0x7cf76c 3df8030000、0x7d0f9a 3b3584c58700、0x7cfe80 894610、0x7cfebc ff05948bb700。负控：0x87c585 全 TSV 零引用且 PE 零 85c58700 字节模式；0x7cfe1d 零直接调用。

## 5 未取得与边界

- setter 的真实入口调用者仍未定位；0 条直接 call 指向它，说明它可能作为内联叶子由父函数 0x7cf77f 内部 falling-through 到达，父函数的上层条件属后续静态目标。
- 0x7cfbdf 对 0x7cfe1c 的再入调用者条件，以及描述符在运行期的消费者身份，留后续静态轮或 win-main 动态取证；本轮不推断运行期值。
- 审计员 56/50 轮超限，结果 marked partial 但产物完整、规则 D 复算 34/34；超限事实记录于第 1 节。
