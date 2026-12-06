# R304 静态本体证据 — setter/getter 函数分离、比较器 guard 独立性与描述符再入 gate

## 0 开局问题与判据

承接 R303 未取得项（LEAD_LOCK ZZZZ）。

问题 A：0x7cf768 的 0x3f8 受限 setter 如何进入，0x7d0f45 比较器的三个直接调用者是否共享同一 0x3f8 guard。H1：setter 是父函数 0x7cf77f 的内联叶子由 fall-through 进入，三个比较器调用者共享 0x3f8 边界检查。H2：setter 是与 getter/分配器由 ret 分隔的独立函数，无直接调用者；三个比较器调用者不使用 0x3f8/[0x87c584] guard。判据：0x7cf768 地址前驱指令字节、直接 call 目标 census、三个调用点至 call 的 60 指令前窗内 cmp/test。

问题 B：0x7cfbdf 再入调用 0x7cfe1c 的条件。H1：由配对游标全局 0xb78b8c/0xb78b90 gate，且是多个构造器入口之一。H2：由寄存器比较 gate，是唯一直接入口。判据：0x7cfbdf 的 40/80 指令前窗、全局引用位置、jcc 目标字节、全 TSV 对 0x7cfe1c 的 call census。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）。全轮仅流式 TSV 与小窗 PE 读；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 结论 |
|---|---|---|---|---|---|
| A | 1529 | work/cn:hy4flash-free | 16 轮 / 232 秒（申请 80，无 OVERTIME） | _r304/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H2 |
| B | 1530 | work/cn:hy4flash-free | 9 轮 / 125 秒（申请 80，无 OVERTIME） | _r304/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H2 |
| Audit | 1531 | work/cn:deepseek-v4.1-flash | 19 轮 / 320 秒（申请 50，无 OVERTIME） | _r304/audit/{audit_r304.py,AUDIT_R304.md,audit_out.txt,audit_pass2.txt} | AUDIT_FINAL 15/15 PASS FAILS=NONE |

产物校验：六份执行卡文件全 LF、零 CR、零反引号。result.txt sha256：A=f38636bc4dac84d1a1292b97b68fd3183d3c7177b98c7b56038f81a5cec60d69，B=4fd592c4f59e14218c0ccda18f74353d0de3f6114b2bf4002c9adb01342efc2b（与 wait 回收一致）。审计产物：AUDIT_R304.md 12223 B / sha 32df5df5…，audit_out.txt 3942 B / sha e45c3e93…，audit_r304.py 15856 B / sha f60f5f2f…。

## 2 问题 A：三个由 ret 分隔的独立函数，H2 成立

0x7cf750-0x7cf77e 的 PE 字节与 TSV 解码一致：

- 0x7cf762 a184c58700（mov eax,[0x87c584]）→ 0x7cf767 c3（ret）：这是 getter 函数，返回有界索引。
- 0x7cf768 8b442404（mov eax,[esp+4]）是 **setter 函数入口**，其前驱地址 0x7cf767 是 ret。因此 setter 不是 0x7cf77f 的 fall-through 内联叶子；R303 的"内联叶子"推断在本轮被证伪。严格表述为：ret 之后的下一地址处存在独立函数入口，而非 fall-through 转移。审计员独立回退同一处错误：cardA 的 SUMMARY_A.md 第 8 行写 "fall-through into 0x7cf768 is confirmed"、result.txt 写 "SETTER_PREDECESSOR_OK YES"，与 PE 字节 0x7cf767=c3 矛盾；该行事实判为错误，H2 判词不受影响，因为真正起作用的是三个比较器调用者无 0x3f8 guard。
- 0x7cf77f 6840010000（push 0x140）是另一个分配函数入口，其首 ret 在 0x7cf79b。

全 TSV 68,245 条解码直接 call 中，指向 0x7cf768 为 0 条；指向伪地址 0x7cf769 为 0 条；指向 0x7d0f45 恰为 3 条（0x7c9745、0x7daaba、0x7daae2）；指向伪地址 0x7d0f46 为 0 条。setter 无直接调用者这一 R303 结论保持，但其"由父函数 fall-through 进入"的解释被本轮字节证据排除。

三个比较器调用点各自 60 指令前窗内，对 0x3f8 立即数及对 [0x87c584] 的 cmp/test 计数均为 0。三个调用者不共享 setter 的 0x3f8 边界检查，guard 独立。H2 确认，H1 被反驳。

## 3 问题 B：寄存器比较 gate 的唯一构造器入口，H2 成立

0x7cfbdf 的字节为 e838020000（call 0x7cfe1c）。紧邻 gate：

- 0x7cfbdb 3bd8（cmp ebx,eax）
- 0x7cfbdd 750e（jne，rel8 +0x0e，目标 0x7cfbed）

jcc 跳过 call；仅当 ZF=1（ebx==eax）时 fall-through 进入 0x7cfbdf。jcc 与 call 相邻，之间无 ret。

40 指令窗内无 0xb78b8c/90/94/98/9c/9d 引用；扩展到 80 指令窗（起点 0x7cfb14）可见三处全局读取：0x7cfb19 读 0xb78b94（count）、0x7cfb1e 读 0xb78b98（base）、0x7cfb63 读 0xb78b8c（walk 起点，送入 eax）。因此 gate 的直接条件是寄存器比较，但参与比较的 eax 源自 0xb78b8c 游标加载；0xb78b94/98 是表初始化读取而非 gate 条件本身。卡 B 的 H2 判词（寄存器比较 gate、唯一入口）成立；H1 的"配对全局直接 gate"按卡面 40 指令口径被反驳，按扩展口径仅间接相关。

全 TSV 指向 0x7cfe1c 的直接 call 恰为 1 条（0x7cfbdf），指向伪地址 0x7cfe1d 为 0 条。唯一直接入口确认。

## 4 主会话独立复算与规则 D

- _r304/lead/ 主会话单次流式复算 24/24 PASS：含 getter/setter/分配器 PE 字节锚点、0x7cf767 ret 前驱、call census 与伪地址负控、三个调用者 60 指令 guard 窗口、0x7cfbdf call/jcc 字节与 jcc 目标、三处全局引用地址、call 前 8 指令无全局引用、builder 与 count 正控、两语料 sha256。
- 审计员 #1531 报 AUDIT_FINAL 15/15 PASS FAILS=NONE。主会话按规则 D 写独立脚本对全部 15 标签（A1-A5/B1-B5/C1-C2）逐条复算，加两卡卫生与 fall-through 订正，共 25/25 PASS。复算要点：A1 字节锚点、A2/A3 伪目标与三窗口 guard 计数、A4/A5 cardA 哈希与判词、B1/B2/B3/B4/B5、C1/C2 卫生；审计员两条独立 call census 路径（字节解码 / 操作数正则）对 0x7cf768=0、0x7d0f45=3、0x7cfe1c=1 完全一致。审计另指出 cardB 的 result.txt 自哈希为 body-prefix（2edb7c22…），整文件 sha256 为 4fd592c4…，本轮钉卡使用整文件值。

## 5 未取得与边界

- setter 的实际调用/进入机制仍未定位：0 条直接 call，且本轮排除了 0x7cf77f fall-through 解释；是否经间接调用、异常/回调或编译器重排进入，静态字节无法区分，需后续静态线索或 win-main 动态落点。
- 0x7cfbdf 的 ebx 来源及 0x7cfe1c 返回描述符的运行期消费者不推断；cmp [ebx+8],0 的具体对象语义留后续静态轮。
- 审计超限或标签订正将在第 4 节如实记录。
