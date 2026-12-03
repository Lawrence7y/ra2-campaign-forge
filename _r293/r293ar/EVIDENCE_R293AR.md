# R293AR 证据 · 覆写槽非 bracket 消费扩展与 0x7cbe1c 上层调用链独立复算

## 待答问题与区分观察

问题一（卡 A）：九张同族 16 槽表中槽 3/4/5/7/8/10 六项覆写，严格口径 call [reg+disp<=0x3c] 对九表槽零命中。这些覆写槽是否存在非 bracket 形态静态消费（lea 槽地址后 call、mov 槽值到寄存器后 call、memcpy 搬移）？
区分观察：若能在 TSV 中把槽 VA 或槽目标值的装载链追到 call reg 或 call [reg+disp]，则给出唯一 VA 链；若只有同值代码地址被直接 call、但没有槽内存装载链，只能定性为同值直接调用，不得宣称槽被读取。

问题二（卡 B）：审计列出的 11 个上层调用者能否由 TSV 直接 call 边独立重建？
区分观察：若候选 VA 本身是 call 指令且操作数等于被调入口，则 CONFIRMED；若只是数据引用、间接调用或函数中间地址则 REFUTED。

## 基线（主会话独立复算）

EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。ImageBase 0x400000；.text RVA 0x1000/VS 0x3df38d/Raw 0x1000/RS 0x3e0000，.rdata RVA 0x3e1000/VS 0x30074/Raw 0x3e1000/RS 0x31000，.data RVA 0x412000/VS 0x367be4/Raw 0x412000/RS 0x6c000。VA 转文件偏移用节 RawPtr + RVA 减节 VirtualAddress。0x7e195c 文件偏移 0x3e195c，0x7e1964 文件偏移 0x3e1964（均 .rdata）。0x7e1964 等于 0x7e195c 加 8，是基表槽 [2]；基表槽 [0]=0x6d1770、[1]=0x7fab38（落 .rdata、非代码）。

## 一、槽位矩阵独立复算（主会话）

九张 16 槽表起点 0x7e1964/0x7e6114/0x7ea6fc/0x7ed404/0x7edfb4/0x7eff54/0x7f0344/0x7f1094/0x7f3058，逐表 16 个 dword 全部落 .text（144/144），仅表示像代码入口、不构成函数定名或运行期虚调用证据。槽 0/1/2/6/9/11/12/13/14/15 九表全同；槽 3/4/5/7/8/10 六项覆写。覆写取值去重计数：槽 3 为 2 值（0x5656d0 x8、0x4c9150 x1），槽 4 为 9 值全不同，槽 5 为 8 值（0x6d0260 x2），槽 7 为 7 值（0x6a5030 x3），槽 8 为 6 值（0x40d270/0x4f42e0/0x653010 各 x2），槽 10 为 8 值（0x4f4bb0 x2）。与 R293AP/R293AQ/R293AQ-AUDIT 完全一致。

## 二、非 bracket 消费扩展搜索（卡 A + 主会话复算）

卡 A（free 1305）一次流式扫描 TSV，四类命中计数：CAT1 字面命中 54、CAT2 lea 槽地址 0、CAT3 mov 源含槽 VA 或目标值 24、CAT4 call/jmp 间接 27347（bracket 23547、纯寄存器 3800），合计 27425。正负控 CONTROL_PASS=True。主会话独立复算完全一致：literal=54、lea_slot=0、mov_src=24、indirect_bracket=23547、indirect_reg=3800。口径限定：23547 与 3800 都是 call 与 jmp 合并口径，精确四分口径为主会话复算的 call bracket 22734 + jmp bracket 813 = 23547、call reg 3797 + jmp reg 3 = 3800；不得把 3800 读成纯 call 寄存器间接。
24 条 CAT3 全是把表基址写入对象字段的指令（0x40d1b2 mov [0x87f7e8],0x7e1964、0x40d295 mov [ebx],0x7e1964、0x4a8830 mov [esi],0x7e6114、0x4f4231 mov [eax],0x7ea6fc、0x4f4c09 mov [esi],0x7ea6fc、0x5bda4a mov [esi],0x7e1964、0x5be0ad mov [ebp],0x7e1964 等），不是从槽读取目标值再调用；静态只证明把九表基址之一写入某对象字段，该字段是否为虚表指针属命名推断，维持 UNDETERMINED。40 个覆写目标值中 25 个作为直接 call 目标出现，合计 27 条（0x5bdf50、0x6d03a0 各 2 条），这只是同值代码地址被直接调用，不能证明槽内存被读取；卡 A 与主会话均明确标注该限定。

结论：六项覆写槽未发现 lea 槽地址后 call、mov 槽值到寄存器后 call 或 memcpy 搬移的可归属静态链；维持静态数据槽定性。运行期是否由 0x87f7e8 等对象的 vptr 动态分派到这些槽，须 win-main 动态取证。

## 三、0x7cbe1c 上层调用链独立复算（卡 B + 主会话复算）

主会话一次流式建全量直接 call 边：解析成功 68245 条、失败 0。目标 0x7cbe1c 四条直接 call：0x7cbde4（e833000000）、0x7cbdf5（e822000000）、0x7cbe04（e813000000）、0x7cbe13（e804000000）。薄包装体 0x7cbddc 内含 push 0、push 0、push [esp+0xc]、call 0x7cbe1c；0x7cbded 内含 push 0、push 1、push [esp+0xc]、call 0x7cbe1c。

审计列出的 11 个候选全部由主会话独立复算为真实 call 指令地址：8 个直接 call 0x7cbddc（0x6bd718 e8bfe61000、0x6bd92f e8a8e41000、0x6bdaf4 e8e3e21000、0x6bdc8c e84be11000、0x6bdd29 e8aee01000、0x6be1b0 e827dc1000、0x6bec51 e886d11000、0x7cd8f3 e8e4e4ffff），3 个直接 call 0x7cbded（0x7cd912 e8d6e4ffff、0x7d4ad8 e81073ffff、0x7dc70c e8dcf6feff）。卡 B（free 1306）独立建边 68245 条，逐条给出 11 条两层链并全部 CONFIRMED，正负控全过。主会话复算的 call 指令地址、裸字节、目标与卡 B 完全一致。

结论：审计线索升格为可复算事实——11 个上层调用点均经薄包装 0x7cbddc（8 路）或 0x7cbded（3 路）到达 0x7cbe1c 消费循环。运行期调用时机与频率仍须 win-main。

结构边界：0x7cbe56..0x7cbe7e 循环遍历的是 .data 数组 [0xb78bc0,0xb78bbc)，该数组在 EXE 文件内无字节（节内偏移 0x366bc0 >= RawSize 0x6c000），与九张 16 槽表无任何静态数据关联；不得把该循环读成九表槽消费。审计按命题字面复核的“11 个候选直接连到 0x7cbe1c 或四个直接调用者”一支为 REFUTED（0/11，四个直接调用者各自入边 0），唯一成立形式是上述两跳经薄包装入口。

## 四、子代理与跨家族审计（规则 D 复算）

- free 卡 1305（R293AR-A）申请 80 轮：报告与 summary.json 落盘 _r293/r293ar/cardA/，CONTROL_PASS=True，报告末行为控制结论行（无字面 DONE 标记）。CAT1 54/CAT2 0/CAT3 24/CAT4 27347 与主会话复算完全一致。实际轮次未回收（wait 600s 超时），不编造。
- free 卡 1306（R293AR-B）申请 80 轮：报告与 summary.json 落盘 _r293/r293ar/cardB/，68245 条直接 call 边、11 条两层链全 CONFIRMED，报告末行为边界声明行（无字面 DONE 标记）。实际轮次未回收，不编造。
- audit 卡 1307（deepseek）申请 50 轮：独立复算报告落盘 _r293/r293ar/audit/report.txt，末尾 DONE。命题 1（槽矩阵）CONFIRMED、命题 2（四类计数与同值调用定性）CONFIRMED、命题 3（两跳调用链 11/11）CONFIRMED、命题 4（过度结论）通过但“vptr”命名判 UNDETERMINED、命题 5（文件偏移）CONFIRMED；按字面读法的“直接连到四个调用者”一支 REFUTED 0/11；运行期触发与对象命名 UNDETERMINED。审计另指出两处计数标签不一致（不影响数值）：CAT4 的 23547/3800 为 call+jmp 合并口径，cardB 的 PARSE_FAILURES 30 实为未建边的采样条数、立即数解析失败真值为 0；均已在证据中标注。
- 主会话按规则 D 独立复算：槽矩阵、非 bracket 四类计数、call/jmp 四分口径、11 条上层调用边、wrapper 体指令逐条命中，全部 CONFIRMED。执行卡的事实断言无需订正，两处措辞/标签已按审计建议收紧。
- 回收纪律：re-tool wait_subagents 1305/1306/1307 轮询 600 秒超时被终止（exit 143，Terminated），未取得 harness 完成标记与实际轮次；三卡产物均已完整落盘且无孤儿子代理进程。该超时归因于 wait 回收环节，不归因于子代理本体 OVERTIME。

## 五、未决项

1. 0x7cbe1c 消费循环及 11 个上层调用点的运行期触发时机与频率：须 win-main。
2. 六项覆写槽经 0x87f7e8 等对象 vptr 的运行期分派是否命中：须 win-main；静态仅证明同值代码地址被直接调用与 vptr 写入，不证明运行期调用。
3. 九张同族表的对象类型命名与 16 槽边界：维持 UNDETERMINED。
4. F23/F35/F24/F29 维持未收口；coverage.tsv/function_atlas.tsv 不可读禁止预估回填；86.19% 原值维持。
