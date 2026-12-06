# R302 静态本体证据 — 0x87c584 写入面订正与 dispatcher 尾部分支

## 0 开局问题与判据

承接 R301 待办的两项静态问题。

问题 A：全局索引 0x87c584 的两处写入点 0x7cf768 与 0x7d0f45 是否共享受 0x3f8 约束的 setter 模式？H1 为共享；H2 为 0x7cf768 所在函数是唯一受 0x3f8 约束的 setter，0x7d0f45 所在函数只是比较器读取该全局。判据是 setter 内的 cmp eax,0x3f8 与 jbe 后的 mov [0x87c584],eax，以及比较器函数内有无对该全局的写入或立即数 0x3f8 比较。

问题 B：0x7cfdf5 的比较和 0x7cfe08 清零之后的尾部分支是回环还是提前退出，0x7cfe1c 是否构造新的 0x14 字节描述符？H1 为提前退出加新描述符构造；H2 为回环加清理路径。判据是 0x7cfdf5 后 jcc 的精确目标与首个 ret，以及 0x7cfe1c 体内对 sibling-count/base 全局的读取、scale-4 lea、字段写回和 count 自增。

语料：_r281_lead/insn.tsv，ra2bench/gamemd.exe，两个 sha256 分别 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e 与 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。全轮仅流式 TSV 与小窗 PE 读；无 gamemd.exe 启动，无整段 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 轮次 | 产物 | 结论 |
|---|---|---|---|---|---|
| A | 1521 | work/cn:hy4flash-free | 25 轮 / 290 秒（80 申请），无 OVERTIME | _r302/cardA/evidence.py, result.txt, SUMMARY_A.md | H2；PE 引用 18/18；5/5 控制 |
| B | 1522 | work/cn:hy4flash-free | 9 轮 / 139 秒（80 申请），无 OVERTIME | _r302/cardB/evidence.py, result.txt, SUMMARY_B.md | H1；PE 引用 17/17；3/3 控制 |
| Audit | 1523 | work/cn:deepseek-v4.1-flash | 28 轮 / 410 秒（50 上限），无 OVERTIME | _r302/audit/audit.py, AUDIT.md（最终 sha ff1e9bc1 / 1132340c） | AUDIT_FINAL PARTIAL：9 PASS / 2 FAIL / 1 UNSUPPORTED；规则 D 主会话复算 11/11 PASS |

## 2 问题 A：唯一 0x3f8 受限 setter

主会话独立复算脚本 _r302/lead/lead_recompute.py 对 PE 做小窗回读：

- 0x7cf76c = 3df8030000，cmp eax,0x3f8。
- 0x7cf771 = 7603，jbe 至 fall-through 之后的 0x7cf776。
- 0x7cf778 = a384c58700，mov dword ptr [0x87c584],eax。
- 0x7d0f9a = 3b3584c58700，cmp esi,[0x87c584]。
- 0x7d0fa0 = 7742，ja 至 0x7d0fe4。
- 0x7d0f45 = 55 push ebp，是函数入口；首个 ret 在 0x7d107c。
- 0x87c584 的 TSV 绝对引用共 5 处；伪地址 0x87c585 零引用。

结论：0x7cf768 是参数加载的函数入口而非写入指令，真正的写入是 0x7cf778；0x7d0f45 也是函数入口而非写入指令，该函数在首个 ret 前无对 [0x87c584] 的写入、无立即数 0x3f8 比较，只在 0x7d0f9a 读取该全局并分支。A2 判据成立，H2 确认；H1 被反驳。卡 A 报告自报 PE cited/matched/mismatched = 18/18/0，主会话逐字节复算全部关键链一致。

## 3 问题 B：提前退出与新描述符构造

主会话独立复算：

- 0x7cfdf5 = 3b1d908bb700，cmp ebx,[0xb78b90]。
- 0x7cfdfb = 7512，jcc 目标 0x7cfe0f，越过 0x7cfe08。
- 0x7cfe08 = 8325908bb70000，and dword ptr [0xb78b90],0。
- 0x7cfe1b = c3， shared epilogue 的 ret。
- 0x7cfe1c = a1948bb700，mov eax,[0xb78b94]，读 sibling count。
- 0x7cfe5f = 8b0d988bb700，mov ecx,[0xb78b98]，读 base。
- 0x7cfe9a = 89460c，mov [esi+0xc],eax；0x7cfeb7 = 893e，mov [esi],edi；0x7cfeb9 = 897e04，mov [esi+4],edi。
- 0x7cfebc = ff05948bb700，inc dword ptr [0xb78b94]；0x7cfec8 = 8bc6，mov eax,esi；0x7cfecc = c3，ret。

结论：jcc 不回环，进入共享 epilogue 并在 0x7cfe1b 返回，H2 的 BACKEDGE_LOOP 被反驳；0x7cfe1c 体读取 count/base，scale-4 lea 0x7cfe6c/0x7cfe75 后写回描述符 +0xc/+0/+4 并自增 sibling count，符合 NEW_DESCRIPTOR_BUILD，H1 成立。卡 B 报告自报 PE cited/matched/mismatched = 17/17/0，控制 3/3。

## 4 主会话独立复算与控制

脚本 _r302/lead/lead_recompute.py 单次流式扫描 1392706 行 TSV，并对 25 项 PE 字节、语料 sha256、伪地址负控和 TSV/PE 窗口字节一致性做断言。结果 25/25 PASS，0 FAIL，输出在 _r302/lead/lead_recompute_stdout.txt。

正控：0x7cf76c 的 3df8030000、0x7cf778 的 a384c58700、0x7cfdf5 的 3b1d908bb700、0x7cfe1c 的 a1948bb700 均在 PE 原字节中命中。负控：0x87c585 全 TSV 零绝对引用；0x7cfe1d 全 TSV 零解码直接调用。

## 5 跨家族审计与规则 D 复算

- 审计 #1523 给出 12 项检查：9 PASS、2 FAIL、1 UNSUPPORTED，AUDIT_FINAL PARTIAL。核心判词与卡片一致，例外都在卡面自报或结构标签层。
- B4：卡 B 报告打印的 output_report 哈希 09fc7230 是写报告前的占位值，最终文件哈希 4b251bed；主会话确认最终哈希稳定，判为报告自报缺陷，不影响核心字节证据。
- A4：卡 A 未声明报告自身哈希，仅打印 TSV/PE/symbols 哈希；主会话独立计算 4ef2ee8c，属 UNSUPPORTED 而非错误。
- B5：卡 B 正文把 894610 的 [esi+0x10] 写入地址误记为 0x7cfe7e；PE 实测 0x7cfe7e = 3bc789（cmp eax,edi），真正 store 在 0x7cfe80 = 894610。审计 BROKEN 标签成立；订正后 15/15 结构项成立，NEW_DESCRIPTOR_BUILD 判词不变。
- 规则 D 复算脚本 _r302/lead/audit_recompute.py 11/11 PASS，输出在 _r302/lead/audit_recompute_stdout.txt。

## 6 未取得与边界

- 0x7cf771 的 jbe 是否总在分配成功后落到 0x7cf778，以及 0x7d0f45 读取的 [0x87c584] 在运行期是否等于容量阈值，属动态值，留 win-main。
- 0x7cfe1c 构造所得描述符的消费者与对象身份不在本轮静态字节口径内，不推断运行期身份。
- 审计已按规则 D 复算，见第 5 节；#1521/#1522/#1523 实际轮次与耗时已由 wait 回收并记入第 1 节。
