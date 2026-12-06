# R306 静态本体证据 — 0x87c584 全局访问普查与 0xb78b8c/0xb78b90 游标配对

## 0 开局问题与判据

承接 R305 未取得项。问题 A：读取全局 0x87c584 的 getter 0x7cf762 与写入它的 setter 0x7cf768 是否构成单写单读标志。H1：全语料仅 0x7cf778 写、0x7cf762 读。H2：另有写者或读者。判据：全 TSV 一次性精确 token 普查并区分读写、PE 字节锚点、负控 0x87c585 零命中。

问题 B：0xb78b8c 与 0xb78b90 是否构成同一函数内成对游标。H1：0x7cfb13 函数体内 0x7cfb63 读取 0xb78b8c 作为起点、0x7cfdf5 比较 ebx 与 0xb78b90 作为退出边界。H2：两全局无此配对。判据：全 TSV 一次性普查、ret 区间归属、PE 字节锚点 0x7cfb03/0x7cfb63/0x7cfdf5。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000）。仅流式 TSV 与小窗 PE 读，未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 判词 |
|---|---|---|---|---|---|
| A | 1537 | work/cn:hy4flash-free | 19 轮 / 253 秒（申请 80，无 OVERTIME） | _r306/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H2 |
| B | 1538 | work/cn:hy4flash-free | 1 轮 / 778 秒（申请 80，报 OVERTIME 12.97' vs 8'；起因是早先一条递归 Glob 过慢转入后台并被终止，后续命令已完成交付） | _r306/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H1（配对限定于 0x7cfb13 函数体） |
| Audit | 1539 | work/cn:deepseek-v4.1-flash | 51 轮 / 671 秒（申请 50，error_max_turns，报 OVERTIME；产物已落盘） | _r306/audit/{audit_r306.py,audit_out.txt} | A2/B3/B_verdict 三项按严格口径 FAIL，主会话按规则 D 复算订正 |

result.txt 整文件 sha256：A=ebd7e7ca5db523be87e84aec6e16443302212d0fcb6814c4fcc72450eb51db64（8278 B），B=031659b06f57f2e73b9d0a7ef08d37e3399b9320e4e3c6ac01eb62c31d6fb424（26400 B）。audit_out.txt sha256 cc7f5fe0adadb3f53038071bb15d482d760853099323867b209e0c8fb07514d1（14427 B），全文 CR=0、反引号=0。三张卡面及全部交付文件零 CR、零反引号。

## 2 问题 A：0x87c584 非单写单读，H2 成立

全 TSV 一次性普查：5 处精确操作数引用，1 写 4 读。

| 地址 | 分类 | 指令 |
|---|---|---|
| 0x7c9473 | R | cmp esi, dword ptr [0x87c584] |
| 0x7cf762 | R | mov eax, dword ptr [0x87c584]（getter） |
| 0x7cf778 | W | mov dword ptr [0x87c584], eax（setter 0x7cf768 的 jbe 落路） |
| 0x7d0f9a | R | cmp esi, dword ptr [0x87c584]（位于 0x7d0f45 比较器） |
| 0x7d339b | R | cmp ebx, dword ptr [0x87c584] |

直接 E8 调用：getter 0x7cf762 = 0，setter 0x7cf768 = 0。间接上下文：0x7cf733 与 0x7cf751 两条 call ebp 位于 getter 附近 16 行内，但属于 0x7cf704 起始的调度函数，不构成 getter 的直接调用。PE 锚点：0x7cf762=a184c58700、0x7cf768=8b442404、0x7cf778=a384c58700，负控 0x87c585 零命中。三处额外读者均为 cmp 比较链，故 H1 被反驳；真实进入机制仍无直接 E8 证据，与 R305 结论一致。

## 3 问题 B：0xb78b8c/0xb78b90 在 0x7cfb13 函数内构成读-比较配对，H1 成立（限定口径）

全 TSV 普查：0xb78b8c 共 4 处（0x7cf7ac W、0x7cfaf8 W、0x7cfb63 R、0x7cfc08 W）；0xb78b90 共 21 处（4 写 17 读）。ret 区间归属：

| 区间 | 8c | 90 | 关键证据 |
|---|---|---|---|
| (0x7cf79b,0x7cf7bc] | 1 | 1 | 0x7cf7ac W / 0x7cf79c W |
| (0x7cf7e7,0x7cfb12] | 1 | 10 | 参数写 0x7cfb03 a3908bb700、0x7cfae7 cmp、0x7cfaf8 W |
| (0x7cfb12,0x7cfe1b] | 2 | 2 | 起点读 0x7cfb63 a18c8bb700、退出比较 0x7cfdf5 3b1d908bb700、清零 0x7cfe08 |
| (0x7d02bd,0x7d038e] | 0 | 8 | 后续独立访问 |

配对限定于 (0x7cfb12,0x7cfe1b]：0x7cfb63 mov eax,[0xb78b8c] 初始化游标，0x7cfdf5 cmp ebx,[0xb78b90] 在 0x7cfe08 清零前比较，两者同属 0x7cfb13 函数。0x7cfb03 的参数写位于前一个函数 (0x7cf7e7,0x7cfb12]，不在同一函数；严格"三点同区间"口径不成立，但卡 B 的 H1 原文明确限定配对在 0x7cfb13 函数体内，故 H1 成立。审计员此三项 FAIL 由主会话规则 D 按卡义订正。

## 4 主会话独立复算与规则 D

- _r306/lead/lead_recompute.py 单次流式复算 **14/14 PASS**：两语料 sha256、行数 1392706、六个 PE 字节锚点、三处负控零命中、getter/setter 零直接调用，以及全部命中表（与执行卡一致）。
- _r306/lead/ruleD_recompute.py 规则 D **25/25 PASS**：逐项复算审计标签并覆盖 A1/A2、B1/B2/B3、A_INDIRECT_ONLY、EXEC_A/B 判词核对。审计严格三点同函数口径的 B3/B_verdict FAIL 与卡义不符，按 H1 限定口径订正；A2_READER_UNIQ 的 FAIL 与 A 卡 H2 一致，予以采纳。
- 无孤儿取证进程：进程检查仅见系统常驻 re_guardian、nas-hub、t628_stats、harness server。未改门禁、FACT_INDEX 或任何历史轮次目录。

## 5 未取得与边界

- 0x87c584 的三处额外读者（0x7c9473/0x7d0f9a/0x7d339b）所在上层条件链尚未逐项回溯；本轮只完成访问点普查与分类。
- getter/setter 零直接 E8 调用，间接进入仍由 R305 的动态落点待办承接，win-main 动态取证，不在 t628 静态轮范围。
- 0xb78b8c/0xb78b90 的运行期游标值、对象身份与分配器返回值不在静态字节口径内。
