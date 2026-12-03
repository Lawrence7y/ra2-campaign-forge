# R301 静态本体证据 — 0x7cfb13 有界索引调用面与双游标字段流

## 0 本轮问题、候选判据、语料

问题：谁以受 0x87c584 约束的索引调用 dispatcher 0x7cfb13，且 0xb78b8c/0xb78b90 在该 dispatcher 与相邻生命周期体中是否构成成对可消费状态？候选 H1 为成对游标；候选 H2 为 0xb78b8c 仅独立 scratch。区分观察为三处 caller 窗口内 cmp reg,[0x87c584] 紧邻入栈索引，以及 0x7cfb13 体内对两个全局的读/写/比较/清零与 0x7cf77f/0x7cfaf8/0x7cfb03 的配对写回。若 0xb78b8c 从未被读，则支持 H2。

语料：_r281_lead/insn.tsv（1392706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）、ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）、out/reverse/symbols.json。流式 TSV + 小窗 PE 校验；无整段 detail 反汇编，无 gamemd.exe 启动，无孤儿取证进程。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 关键结论 |
|---|---|---|---|---|---|
| A | 1517 | work/cn:hy4flash-free | 80 轮申请；进程超过 10 分钟，后台 wait 被 killed，最终产物已落盘；实际轮次未能回收 | _r301/cardA/evidence.py, result.txt, SUMMARY_A.md | 3 个 PROVEN_BOUNDED 调用者；H1 SUPPORTED；437 地址 PE 零失配；4/4 控制 |
| B | 1518 | work/cn:hy4flash-free | 80 轮申请；后台 wait 被 killed，实际轮次未能回收 | _r301/cardB/evidence.py, result.txt, SUMMARY_B.md | 生命周期体字段流；H1 SUPPORTED；184 地址 PE 零失配；2/2 控制 |
| Audit | 1519 | work/cn:deepseek-v4.1-flash | 37 轮 / 274 秒，无 OVERTIME | _r301/audit/AUDIT.md | 10 项独立只读审计全 PASS；O1/O5 stale 哈希观察由主会话复算后消除 |

## 2 调用面：三个调用者全部有界

精确解码 E8/E9 目标 0x7cfb13 共 3 处，伪目标 0x7cfb14 为 0：

- 0x7c9484：e88a660000，disp +26250；函数 0x7c946e，first ret 0x7c94bb；索引 esi 在 0x7c946f（8b742408）定义，0x7c9473（3b3584c58700）cmp esi,[0x87c584]，0x7c9483 push esi。
- 0x7d0fb6：e858ebffff，disp -5288；函数 0x7d0f45，first ret 0x7d107c；0x7d0f9a（3b3584c58700）cmp esi,[0x87c584]，0x7d0fb5 push esi。
- 0x7d33ab：e863c7ffff，disp -14493；函数 0x7d3374，first ret 0x7d33fc；索引 ebx 在 0x7d3383（8bde）定义，0x7d339b（3b1d84c58700）cmp ebx,[0x87c584]，0x7d33aa push ebx。

全部在三调用点前 30 指令窗内出现边界比较，分类 PROVEN_BOUNDED。0x87c584 另两处引用为 0x7cf762（a184c58700）读与 0x7cf778（a384c58700）写，属该索引的 getter/setter 数据流。

## 3 dispatcher 0x7cfb13 体内双游标实证

0x7cfb13 入口到 first ret 0x7cfe1b 共 275 条指令，体字节 sha256 07cceb7ee3656ad180ca2d20b0b00bf140c736b15dbad4d81fc84040961c8c11。关键字节：

- 0x7cfb19 a1948bb700 mov eax,[0xb78b94]；0x7cfb1e 8b15988bb700 mov edx,[0xb78b98]；随后 lea eax,[eax+eax*4]、lea edi,[edx+eax*4] 得 base+count*0x14 尾界。
- 0x7cfb63 a18c8bb700 mov eax,[0xb78b8c]；0x7cfb6a cmp ebx,edi；0x7cfb71/0x7cfb74 读 [ebx+4] 与 [ebx]；0x7cfb7f add ebx,0x14；0x7cfb82 cmp ebx,[ebp-4]；jb 回环。这是把 0xb78b8c 作为本轮 walk 起点的直接证据。
- 0x7cfb8a/0x7cfb91/0x7cfbc7/0x7cfbc9 再从 edx 基址做第二轮搜索；0x7cfc08 891d8bb700 mov [0xb78b8c],ebx 写回游标；0x7cfdf5 3b1d908bb700 cmp ebx,[0xb78b90]；0x7cfe08 8325908bb70000 and [0xb78b90],0。

结论：H2 被 0x7cfb63 的读取与 0x7cfc08 的写回直接反驳。H1 在“两个全局均参与 dispatcher 的 load/store/compare/clear”层面成立。0xb78b90 是上界/守卫状态，0xb78b8c 是保存并推进的当前位置；运行期语义不推断。

## 4 生命周期体字段流与容量自洽

- 0x7cf77f initializer：push 0x140；HeapAlloc 返回 eax；0x7cf794 存 [0xb78b98]；0x7cf79c/0x7cf7a3 清零 [0xb78b90]/[0xb78b94]；0x7cf7ac 存 eax 到 [0xb78b8c]。卡 B 特别纠正：0x7cf7ac 存的是基址指针，不是立即数 1。
- 0x7cf7e8 free/removal body：0x7cfaf8 mov [0xb78b8c],ecx（ecx 来自 [0xb78b98] 基址）；0x7cfb03 mov [0xb78b90],eax（调整后游标）；与 dispatcher 读回形成配对。
- 0x7cf6ed cleanup：不直接读写这两个候选游标，而是通过兄弟全局 [0xb78b94] 计数与 [0xb78b98] 基址做 base+idx*0x14、[esi+0xc]/[esi+4]、HeapFree 0x7cf751 与 HeapDestroy 0x7cf759。
- 容量自洽：16（0x10）*0x14=0x140，与 initializer 的 HeapAlloc 0x140 相等。
- 体字节 sha256：dispatcher 0x7cfb13..0x7cfe1b = 07cceb7e...；cleanup 0x7cf6ed..0x7cf761 = e19f9ad3...；free path 0x7cf7e8..0x7cfb12 = 73cef5b5...；均由主会话以 TSV 行字节独立复算一致。

## 5 主会话复算与正反控

_r301/lead_recompute.py 独立脚本最终 33/33 PASS、0 FAIL：输入 sha、三处 call 目标、伪目标零命中、first ret、五组关键字节、三处 [0x87c584] 比较操作数、15 个 PE 锚点零失配、三体 sha256、容量等式、两卡控制标记、A 卡最终脚本与报告 sha 与 SUMMARY_A 一致性、四文件 LF/零反引号、审计产物存在与计数均通过。卡 A 在审计期间多次重写，审计 O1/O5 指出的旧哈希 stale 已通过最终磁盘 sha256 与 SUMMARY_A 同步消除；主会话复算针对最终产物重跑。卡 A 4/4 控制：0x7c9473 正控、descriptor reads 正控、伪目标 0x7cfb14 负控、邻近 0xb78ba0 零引用负控。卡 B 2/2 控制：0x7cfabd lea + 0x7cfac0 shl + 0x7cfae1 dec + 0x7cfae7 cmp 正控、合成 0xb78b8d 零精确引用负控。审计 1519 10/10 PASS、0 REFUTED、0 UNSUPPORTED；规则 D 复算成立，O3 算术身份与 O4 重名仅为表述观察，不改判词。

## 6 排除项与仍缺证据

已排除：0xb78b8c 是 dispatcher 从不读取的独立 scratch；三个调用者索引未受 [0x87c584] 约束；0x7cf7ac 写立即数 1。本轮不把运行期游标数值、对象身份、容器运行期值或调用成功与否纳入结论。仍缺：0x87c584 的两个写入者 0x7cf768/0x7d0f45 上层调用条件、0xb78b90 在 0x7cfdf5 之后的分支语义、0x7cfe1c 分配新描述符体的字段来源，这些作为下轮静态待办；动态项仍留 win-main。门禁/FACT_INDEX 未改。
