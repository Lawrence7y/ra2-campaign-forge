# R293AS 证据 · 九表槽入口定量判据与槽外结构边界

## 0. 问题与区分观察

- 问题 A：九张同族 16 槽表的 144 个槽值全部落 .text，是否真的具有区别于随机 .text 地址的函数入口特征？
- 区分观察 A：用同一 P/Q/R 判据比较槽值组与随机基线；若命中率无差异，只能称随机代码地址数据槽；若显著高于随机，可称“有函数入口样值与直接 call 入边的代码指针数据槽”，但仍不能推出运行期虚表读取或对象类型命名。
- 问题 B：0x7e19ac（0x7e1964+0x48，值 0x5bda80）能否与九表归为同一结构族？
- 区分观察 B：若同族，九表 B+0x48 应有一致的值/写入/引用模式；若多数槽外 dword 只有代码入口样值而无对象初始化或字段读取证据，则同族扩展假设应 REFUTED。

## 1. 输入哈希与判据定义

- exe_sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- tsv_sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- P：A..A+12 内 push ebp + mov ebp,esp，或 ebx/esi/edi/ebp 中至少两个不同 push，或 sub esp,imm，或 mov edi,edi。
- Q：A-1 起向前连续 0xCC/0x90 至少 1 字节，且最近非 padding 前驱为 ret/int3/jmp。
- R：TSV 中 call/jmp 直接目标等于 A 的指令条数。

## 2. S1044 槽入口判据主会话复算

来源：_r293/r293as/slot_entry.json、slot_entry_report.txt。主会话脚本 _r293/r293as/main_recalc.py 独立重算 JSON 列并用 _r293/lib293.py 的 Corpus.callers 复核 R 边。

| 组 | n | P | Q | R>0 | R 边和 |
|---|---:|---:|---:|---:|---:|
| 144 槽 | 144 | 46 | 134 | 78 | 1476 |
| 去重 50 槽值 | 50 | 20 | 48 | 32 | 190 |
| 40 覆写目标 | 40 | 17 | 39 | 27 | 30 |
| 随机基线 1000 | 1000 | 55 | 47 | 10 | 27 |
| 负控 200 | 200 | 17 | 13 | 0 | 0 |

率值：144 槽 P=31.94%、Q=93.06%、R>0=54.17%；随机基线分别为 5.5%、4.7%、1.0%。负控 P=8.5%、Q=6.5%、R=0%。

R 边口径复核：slot_rows/override_rows/random_rows/negative_rows 与 lib293.py Corpus.callers 的 mismatch 均为 0；Corpus 可见目标 17997、边和 83249。edge_mismatches 三项（0x652cf0 0 vs 1、0x6a5000 0 vs 1、0x6d03a0 2 vs 3）属于卡内不同计数口径/边表差异，不等于主会话复算失败，证据中只按本轮 TSV 直接 call/jmp 目标口径使用。

结论：槽值组 P/Q/R 均显著高于随机基线，能排除“随机代码地址数据槽”。最强允许表述：这些 dword 是代码指针数据槽，具有函数入口样值和直接 call/jmp 入边；覆写槽呈现多变入口，常量槽呈现九表共用固定桩。不得据此称“运行期虚表读取”、对象类型名或实际函数入口表；这些需要 win-main 动态取证。

## 3. S1045 九表槽外 dword 与 0x7e19ac 复算

九表起点：0x7e1964、0x7e6114、0x7ea6fc、0x7ed404、0x7edfb4、0x7eff54、0x7f0344、0x7f1094、0x7f3058。

主会话 PE 读值 + Corpus.callers 复算：

| 偏移 | 落 .text | 直接入边为正 |
|---|---:|---:|
| B+0x40 | 9/9 | 3/9 |
| B+0x44 | 9/9 | 0/9 |
| B+0x48 | 9/9 | 1/9 |

B+0x40 的三条入边来自 0x7eff54（0x63fb20，入边 1）、0x7f0344（0x653100，入边 1）、0x7f3058（0x6a6c30，入边 1）。B+0x48 唯一有入边的是首表 0x7e19ac=0x5bda80，共 12 条直接 call 入边：0x52c394、0x52daf4、0x560da9、0x5610bf、0x63a727、0x63aa59、0x63ac4e、0x653d6a、0x6856ff、0x685e4f、0x6864d8、0x6865ee。其余八表 B+0x48 值均为 0x4c9150，入边 0。

TSV 字面地址引用：九表 B+0x40/B+0x44/B+0x48 的地址本身作为写/读/引用均 0；0x7e19ac 字面写入者 0、读取者 0、字面引用 0。

结论：0x7e19ac 的值 0x5bda80 有 12 个同值直接 call 入边，但没有任何静态证据表明 0x7e19ac 这个 dword 被读为函数指针或对象字段。九表 B+0x48 虽 9/9 落 .text，但只有 1/9 值有直接入边且地址写/读/引用全 0，同族扩展假设 REFUTED=True。若要把 0x7e19a4/0x7e19a8/0x7e19ac 纳入九表结构，必须另取对象初始化或字段读取证据，当前 TSV 字面引用 0 不足。

## 4. 正反控与子代理

- free 卡 1309（S1044，magpie-anthropic/work/cn:hy4flash-free，申请 80 轮）：实跑 8 轮，产物 slot_entry_report.txt 与 slot_entry.json，报告 sha256 前 16 位 a0143169b91b73b0、JSON 前 16 位 43e3f3ce2b3084c，正反控 all_pass=true，DONE。
- free 卡 1310（S1045，同模型，申请 80 轮）：实跑 9 轮，产物 layout_report.txt 与 layout.json，DONE；正控 0x7e1964 16 槽 16/16 .text，负控随机 .data 窗口 B+0x48 0/9 .text。
- audit 卡 1311（deepseek，申请 50 轮）：派发成功，但逐条磨预算且未在收口前产出 /tmp/s1046_audit.txt；wait 回收 exit=143，主会话按精确 PID 终止审计子代理与 wait 进程。未取得 harness 完成标记与实际轮次，不编造。无本体 [OVERTIME] 标记，按 wait 回收未完成记录。
- 规则 D：主会话已写 main_recalc.py 独立复算全部数值、R 边口径、PE 值与正反控，结论 CONFIRMED；审计结论未回收不作为事实来源。
- 无孤儿执行卡进程；审计等待进程在收口前按终止处理（若后台 wait 仍存在，需记录为回收环节残留而非本体执行）。

## 5. 未决项

1. 144 个槽值在运行期是否作为 vptr 被读取：须 win-main；静态只支持入口样值与直接入边。
2. 0x7e19ac 是否被对象初始化或字段读取消费：须 win-main；静态字面写/读/引用均 0。
3. 九表对象类型名、16 槽边界与槽外字段真实归属维持 UNDETERMINED。
4. F23/F35/F24/F29 维持未收口；coverage.tsv/function_atlas.tsv 不可读禁止预估回填，86.19% 原值维持。
