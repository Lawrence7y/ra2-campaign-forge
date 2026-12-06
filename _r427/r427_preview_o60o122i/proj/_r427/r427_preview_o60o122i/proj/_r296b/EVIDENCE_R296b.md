# R296b 静态本体证据 — 0x87c584 三比较点寄存器来源与 0x7cfb03 写入源

## 0 开局问题与判据

承接 R296。问题 A：三处 0x87c584 比较点使用的寄存器值是否来自同一上游表达式。H1：不同表达式；H2：共享表达式。判据：64 行窗口内最近寄存器定义指令的地址、助记符、操作数与源类型。问题 B：0x7cfb03 写入 [0xb78b90] 的源 eax 是否来自单一显式序列。H1：单一来源；H2：多来源。判据：24 行窗口内 eax 写入次数与最近调用。语料 TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。仅流式 TSV 与小窗 PE 读，未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 判词 |
|---|---|---|---|---|---|
| A | 1545 | work/cn:hy4flash-free | 4 轮 / 137 秒（申请 80，无 OVERTIME） | _r296b/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H1 |
| B | 1546 | work/cn:hy4flash-free | 17 轮 / 238 秒（申请 80，无 OVERTIME） | _r296b/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H2 |
| Audit | 1547 | work/cn:deepseek-v4.1-flash | 后台等待超过 10 分钟未回收；审计脚本与 audit_out.txt 已落盘，停精确 PID | _r296b/audit/{audit_r296b.py,audit_out.txt} | 卡 A AGREE；卡 B 行级事实 AGREE、H2 判词 DISAGREE（经规则 D 复算采信） |

result.txt sha256：A=4228bd62d96fc00f091746f5e872fcc15d3c1d257c0da6a9eda57713568e59b8，B=aab4fa427fc563d3fd9953dec454439eae50eb2896f1bb7143cd523e4acc5ae2。lead_recompute.txt sha256 f439a566c7d3e0eb0772c307ffb7e56bb34e9dc942937daebd36424d0ae11df9，60/60 PASS。ruleD_audit_recompute.txt sha256 947adfa7fc1991d5542062299c232de0b880e44e731c2d6b9172f858b1ac0552，21/21 PASS。audit_out.txt sha256 06befa450e17e5d4e56846445c400d8713b44d9ea0069c353315b14eae6e1e53，205/205 PASS。全部执行卡与审计产物零 CR 反引号检查：执行卡产物零反引号；审计脚本含四个字面反引号字符（ hygiene 自述所需），不作为卡面使用。

## 2 问题 A：三比较点寄存器来源不同，H1

| 比较点 | 比较寄存器 | 最近定义指令 | 行距 | 源类型 |
|---|---|---|---|---|
| 0x7c9473 | esi | 0x7c946f mov esi, dword ptr [esp + 8] | 1 | 栈槽 |
| 0x7d0f9a | esi | 0x7d0f60 mov esi, dword ptr [ebp + 0xc] | 20 | 栈槽 |
| 0x7d339b | ebx | 0x7d3383 mov ebx, esi | 11 | 寄存器 |

三个定义表达式不同（两个不同的栈槽偏移与一次寄存器搬移），故判 H1。比较行原始字节：0x7c9473=3b3584c58700，0x7d0f9a=3b3584c58700，0x7d339b=3b1d84c58700；首个条件跳转 ja 分别到 0x7c949d、0x7d0fe4、0x7d33c0。负控 0x7c9474/0x7d0f9b 错位读取与对齐编码不同。64 行窗口内对比较寄存器的写入计数分别为 6、2、6，最近定义者无中间遮蔽。

## 3 问题 B：0x7cfb03 写入源多来源，H2

0x7cfb03 指令为 mov dword ptr [0xb78b90], eax，源寄存器 eax。24 行窗口内 eax 写入七处：0x7cfab2、0x7cfabd、0x7cfac0、0x7cfac5、0x7cfadb、0x7cfaef、0x7cfb00。最近调用 0x7cfad6 调用 0x7ca090，但其返回值随后被 0x7cfadb 覆盖。PE 锚点 0x7cfb03=a3908bb7008935888bb7005f5e5bc9c3；负控 0x7cfb04=908bb7008935888bb7005f5e5bc9c355。

Card B 的 H2 判词经跨家族审计与规则 D 复算后订正为：窗口级 H2（七处 eax 写入）为真的句法事实；严格数据流口径下 H2 被否证。原始 TSV 显示 0x7cfafe jmp 0x7cfb03 是唯一进入存储点的分支，0x7cfb00 的 eax 重载只由 0x7cfa1b 与 0x7cfa92 到达。两条可达路径上 eax 都从同一栈槽 [ebp+8] 重载（0x7cfadb 或 0x7cfb00），唯一差异是 0x7cfaed jbe 是否跳过 0x7cfaef sub eax,0x14。早期 0x7cfab2/0x7cfabd/0x7cfac0/0x7cfac5 的计算链被 0x7cfadb 覆盖，0x7cfad6 调用返回值也被覆盖。因此七处窗口写入不是七个存活来源；可复算结论是“单一源位置 [ebp+8] 加条件减 0x14”，而非多源歧义。PE 锚点 0x7cfb03=a3908bb7008935888bb7005f5e5bc9c3；负控 0x7cfb04=908bb7008935888bb7005f5e5bc9c355。运行期值、对象身份与分配器返回值不在静态字节口径内。

## 4 主会话独立复算与规则 D

_r296b/lead/lead_recompute.py 单次流式复算 60/60 PASS：两语料 sha256、1392706 行、PE sha256、ImageBase、三比较行、三条件跳转、三最近定义者、PE 对齐锚点、两组负控、0x7cfb03 写入操作数、7 处 eax 写入地址、最近调用、两份 result sha256、全部产物零 CR 零反引号。审计 #1547 的 205/205  PASS 与 B 控制流结论由 _r296b/lead/ruleD_audit_recompute.py 独立复算 21/21 PASS 后采信（规则 D）：卡 A 判词 AGREE，卡 B 行级事实 AGREE 但严格数据流 H2 被否证。无孤儿取证进程；门禁、FACT_INDEX 与历史轮次目录未改。

## 5 未取得与边界

三处 0x87c584 比较点的完整函数参数来源仍未覆盖；0x7cfb03 写入 eax 的跨基本块控制流合并结果需要更宽 CFG，静态 TSV 口径只能给出窗口内写入集合与直接跳转路径。getter/setter 间接进入与运行期落点仍归 win-main。
