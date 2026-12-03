# R296 静态本体证据 — S1/S3 比较寄存器 CFG 到达定义与 S3 回路不敏感性

## 0 开局问题与判据

R296c 确认 S2（0x7d0f9a 的 esi 比较）因 0x7d106b jne 0x7d0f75 后向边使回圈内 0x7d0fee/0x7d1040 的 and esi,0xfffffff0 参与比较寄存器改写，CFG 迭代数据流给出 3 个到达定义而非线性 last-write-wins 的 1 个。本轮把同一方法外推到 S1 与 S3：

- Q1：S1 0x7c9473 cmp esi,[0x87c584]（函数 0x7c946e）是否存在后向边导致回路重定义 esi？H1 无回路、单一到达定义 0x7c946f；H2 有回路与额外到达定义。
- Q2：S3 0x7d339b cmp ebx,[0x87c584]（函数 0x7d3374）的 0x7d33e9 jmp 0x7d3394 后向边是否改写 ebx？H1 回路体无 ebx 写、单一到达定义 0x7d3383，与 S2 不同；H2 回路改写 ebx，与 S2 对称。

判据：全函数窗口内后向边计数、比较寄存器写集合、回路体 [0x7d3394,0x7d33e9] 内 ebx/esi 写计数、PE 字节锚点；S2 作为正控必须复现 3 个到达定义。

语料：insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e（1392706 行）；gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text RVA 0x1000 文件偏移 0x1000。全程仅流式 TSV 与有界 PE seek；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编，无孤儿进程。

## 1 执行卡与审计

| 卡 | 任务号 | 模型 | 实际轮次 | 交付物 | 结论 |
|---|---|---|---|---|---|
| A | 1553 | work/cn:hy4flash-free | 10 轮 / 140 秒（申请 80，无 OVERTIME） | _r296/cardA/{evidence.py,result.txt,SUMMARY_A.md} | S1 H1、S3 H1、S2 正控 3/3 |
| B | 1554 | work/cn:hy4flash-free | 19 轮 / 235 秒（申请 80，无 OVERTIME） | _r296/cardB/{evidence.py,result.txt,SUMMARY_B.md} | S3 回路 0 ebx 写、S1 无后向边、S2 正控 PASS |
| 审计 | 1555 | work/cn:deepseek-v4.1-flash | 18 轮 / 479 秒（无 OVERTIME） | wait 回收文本（P5-P7 被输出截断未返回） | P1/P2/P3/P4 全 PASS，P2 附 ABI 依赖 |

result.txt 链摘要：A=20dc94b05f238df79b1d93a516fd007150aa951e175f73ec713f80722083b344，B=87611ce4ec3b90d8bad88442f41b108ddd4d2d858bdee8400117bfcb410d97ea。主会话按脚本内 emit 链算法尝试独立重放 A/B 链值未匹配（种子串口径未从脚本中读出），如实记为未复算项；不影响基于 TSV/PE 的实质结论。

## 1b 跨家族审计与主会话规则 D 复算

审计员 #1555 返回 P1（S1 无后向边、单一到达定义）、P2（S3 回路 30 行 ebx/esi 零写、单一到达定义）、P3（前向跳转不构成 ebx 额外到达定义）、P4（S2 正控 2 后向边与 6 条回路 esi 写）全部 PASS；P5-P7 因 wait 输出在 P4 中途截断未返回，不能算已审。P2 有一条重要 ABI 依赖：回路内 5 个 call 中 0x7d06e8 体内有 call eax（回调取 [0xb782c8]），静态不可解析；结论成立依赖该回调遵守 ABI 保持 ebx。这是 S3_H1 中唯一无法机器验证的环节，如实记录。

主会话按规则 D 亲自复算：S1/S3 全写集合与回路体 30 条指令直接枚举（ebx 写 0、esi 写 0）、P3 空隙 esi 写恰好 {0x7d338d,0x7d338e,0x7d3391} 且 ebx 写 0、P4 S2 回路 6 条 esi 写逐条一致、P5 六个 PE 锚点与 +1 负控全部匹配（_r296/lead/lead_recompute_out.txt）、P7 check_disc 两次输出一致仅 C16/C16b FAIL。复算均 PASS，采信审计 P1-P4 的实质结论但补入 ABI 边界。

## 2 Q1：S1 无后向边，esi 单一到达定义

Card A 在 [0x7c946e,0x7c94bb] 找到 4 条跳转全部向前，后向边 0； ESI 写 5 处但 0x7c94a3 pop esi、0x7c94a7 and esi,0xfffffff0 均在 cmp 0x7c9473 之后，不影响比较值。0x7c9473 的 esi 唯一到达定义为 0x7c946f mov esi,[esp+8]。Card B 独立检查 S1 窗口内无任何跳转目标落在 def 与 cmp 之间，S1_BACKEDGE_INTO_GAP=0。H1 成立，S1 与 S3 同属回路不敏感型而非 S2 型。

PE 锚点：0x7c9473=3b3584c587005777216a09e8，+1 负控 0x7c9474=3584c587005777216a09e872；均实测匹配。

## 3 Q2：S3 有后向边但回路不写 ebx，H1 成立

Card A 在 [0x7d3374,0x7d33fb] 找到 9 条跳转，其中唯一后向边 0x7d33e9 jmp 0x7d3394 的目标落在 def 0x7d3383 与 cmp 0x7d339b 之间；全函数 ebx 写仅 0x7d3383 mov ebx,esi 与 0x7d33fb pop ebx（后者在 cmp 之后）。0x7d339b 的 ebx 唯一到达定义为 0x7d3383。

Card B 独立列出回路体 [0x7d3394,0x7d33e9] 的 30 条指令，ebx 写 0、esi 写 0；0x7d338e add esi,0xf 与 0x7d3391 and esi,0xfffffff0 位于回路目标 0x7d3394 之前，回路重入不会重做对齐。因此 0x7d337b imul esi,[esp+0x14] → 0x7d3383 mov ebx,esi 是比较值的唯一传播链，esi 后续改写不影响 ebx。H1 成立，S3 与 S2 不对称。

PE 锚点：0x7d33e9 起 5 字节=eba9536a00（jmp -0x57），0x7d3383=8bde，0x7d339b=3b1d84c58700771d6a09e84b；+1 负控均不同。

## 4 正控与主会话复算

S2 正控：Card A 复现 3 个到达定义 {0x7d0f60,0x7d0fee,0x7d1040}；Card B 确认 0x7d106b jne 0x7d0f75 后向边落在 def 与 cmp 之间且回路含 0x7d0fee and esi,0xfffffff0，方法对 S2 敏感。

主会话直接复算（_r296/lead/lead_recompute.py，逐条列 TSV 行 + pefile 实测段表）：TSV/PE sha256 与行数匹配；S1 后向边 0、S3 后向边 1；直接枚举 S3 回路体 [0x7d3394,0x7d33e9] 得 30 条指令、ebx 写 0、esi 写 0；全函数 ebx 写仅 0x7d3383 与 0x7d33fb；所有 PE 锚点 +1 负控均不同。主会话的简化 reaching-def 近似因把 0x7d33fb pop ebx 与 S2 的 0x7d0fea/0x7d103c 等非支配写纳入而 OVER-INCLUDE，这在 _r296/lead/lead_recompute_out.txt 中如实保留；Card A 使用迭代 CFG 固定点算法更精确。主会话采信 Card A/B 的一致结论并以直接枚举独立验证其核心数字。

## 5 门禁状态复测（次优先）

check_disc.py 连续两次运行均 rc=1、输出 3047 字节、输出 sha256 前缀 17d5318454f5af76、失败集合恰为 {C16,C16b}（C16 两段 section body 低于 floor，C16b 65 个未 pin section > 2）。C11 当前：claims-none 12 ids=[3,4,11,12,13,14,15,17,22,26,27,28]，frozen-class 12 ids=[1,2,5,6,7,8,9,10,18,20,24,25] sha256 5fc21cfece52f1e4 OK，col7 machine-check ok=0 fail=0 frozen-unverifiable=12 claims-none=19，C18 明示 zero is STRUCTURAL。R137 的 5 FAIL（C11 id 3,4,22,27,28）描述已过期，当前实际为 2 FAIL。本轮仅复测现态，不改门禁。

## 6 未取得与边界

S1/S3 比较寄存器与全局 [0x87c584] 的运行期值、函数实参来源、对象身份仍归 win-main 动态取证。S2 循环多次迭代时 [ebp+0xc] 被改写后的运行期值同样未取得。本轮未新增 FACT_INDEX 条目，未改门禁；证据按证据标准落 _r296/ 供后续版本目录与指针流程使用。
