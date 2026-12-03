# R293AQ 证据 · 同族表槽位严格交叉引用与数组消费点静态定位订正

## 待答问题与区分观察

问题一：九张同族 16 槽表中，十项全同槽与六项覆写槽，能否用严格口径 call 寄存器间接交叉引用区分基类共享入口与派生覆写入口？
区分观察：若某槽以表基址加固定位移的 call [reg+disp] 被引用，且模式在九表间有差异，则提示覆写结构；若严格口径全部零命中，则只能称静态数据槽，运行期分派留 win-main。

问题二：沿 0x7c970c 的数组装载链，寄存器与栈传播能否静态收敛到确定的间接消费点，还是只能称消费点不可定位？
区分观察：若装载的数组基值在 TSV 中可追到 call [reg] 或 call eax 且操作数与端点引用对齐，则消费点静态可定位；若所有使用都只是直接调用参数、算术与内存写回，则不可定位。本轮审计提出反例 0x7cbe73 call eax，由主会话独立复算裁定。

## 基线

EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。ImageBase 0x400000，段表 .text RVA 0x1000/VS 0x3df38d/Raw 0x1000/RS 0x3e0000，.rdata RVA 0x3e1000/VS 0x30074/Raw 0x3e1000/RS 0x31000，.data RVA 0x412000/VS 0x367be4/Raw 0x412000/RS 0x6c000。VA 转文件偏移按节 RawPtr 加 RVA 减节 VirtualAddress；超 RawSize 的节内尾部为 BSS 式无文件字节。0x7e195c 文件偏移 0x3e195c (.rdata)，0x7e1964 文件偏移 0x3e1964 (.rdata)，0xb78bc0/0xb78bbc 在 .data 节内偏移超 RawSize，文件内无字节。

## 一、九张同族表槽位矩阵（主会话独立复算）

九张 16 槽数组起点：0x7e1964、0x7e6114、0x7ea6fc、0x7ed404、0x7edfb4、0x7eff54、0x7f0344、0x7f1094、0x7f3058。0x7e1964 等于 0x7e195c 加 8，是基表 0x7e195c 的槽 [2] 视角；0x7e195c 起 18 dword 为 0x6d1770、0x7fab38（落 .rdata，非代码）、随后 16 项即 0x7e1964 起的 16 槽。

逐槽全九表一致性：槽 0/1/2/6/9/11/12/13/14/15 九表全同；槽 3/4/5/7/8/10 六项随表变化。与 R293AP 声明完全一致。覆写槽示例：槽 4 九表依次为 0x40d290、0x4aebf0、0x4f4c00、0x588bf0、0x5be9e0、0x6404b0、0x6587a0、0x6938f0、0x6ac7f0；槽 3 仅 0x5656d0 与 0x4c9150 两值。16 槽值全部落 .text（16/16），但落 .text 只说明像入口地址，不构成函数定名或运行期虚调用证据。

严格口径 call 寄存器间接扫描：TSV 中助记以 call 开头且操作数含方括号共 23547 条（与 R293AP 一致）；其中 disp 不超过 0x3c 的 call [reg+disp] 为 6032 条，与 R293AP 主会话口径一致。对九张表任一基址或其近邻位移的直接操作数命中为 0；近邻 mov 装载口径亦为 0。唯一的近位移命中是 0x4f3f0e call dword ptr [0x7ea6cc]，该地址是同族前一成员邻接字段而非九表槽位移，不计入。结论：十项全同槽与六项覆写槽在严格口径下均无可静态定位的 call [reg+disp] 指向，不能据此区分基类共享与派生覆写的运行期行为；九表槽维持静态数据槽定性。

## 二、0x87f7e8 首 vptr 与间接调用旁证（审计提出、主会话复算）

0x87f7e8 在 TSV 中操作数级引用 3698 条，绝大多数为 mov ecx,0x87f7e8（对象方法 this 装载）。0x40d1b2 写 [0x87f7e8]=0x7e1964；0x40d1bc 写 [0x884d00]=0x7e195c，后者在 TSV 中仅此 1 条写入、无读取，静态未见读取不等于运行期无用。

主会话复算确认两处经 0x87f7e8 的间接调用：
- 0x429331 mov edx, dword ptr [0x87f7e8]；0x42933e ff12 call dword ptr [edx]，即槽 +0x00 间接调用。
- 0x6933ac mov ecx, 0x87f7e8；0x6933b1 ff5248 call dword ptr [edx + 0x48]，即槽 +0x48 间接调用（edx 在同函数更早装载，主会话仅确认该指令存在与操作数形态，不把 +0x48 归属为 16 槽表内槽）。
两处仅证明静态存在经 0x87f7e8 的寄存器间接调用，不能证明 0x7e1964 某特定槽在运行期被调用；触发条件与 0x87f7e8 运行期值留 win-main。

## 三、数组消费点静态定位订正（本轮核心结论）

R293AP 与卡 B 结论为“登记去向可见、消费点静态不可定位”。审计 R293AQ-AUDIT 提出反例，主会话独立复算如下：

0x7cbe56..0x7cbe7e 共 15 条 TSV 指令：0x7cbe56 mov eax,[0xb78bc0]（取头）、0x7cbe5f mov ecx,[0xb78bbc]（取尾）、0x7cbe66 lea esi,[ecx-4]、0x7cbe6d mov eax,[esi]（取表项）、0x7cbe6f test eax,eax、0x7cbe73 ff d0 call eax（非零则调用）、0x7cbe75 sub esi,4、0x7cbe78 cmp esi,[0xb78bc0]、0x7cbe7e jae 0x7cbe6d（回边）。这是从尾向头遍历 [0xb78bc0,0xb78bbc) 数组、对每项非零函数指针执行 call eax 的静态可定位消费循环。call eax 操作数为纯寄存器、无方括号，因此按卡的严格口径（操作数含方括号）计数为 0 成立，但“消费点不可定位”不成立——这是口径与事实的分叉点，本证据明确订正：严格 bracket 口径计数 0 属实，数组消费点静态可定位到 0x7cbe73 call eax。

0x7cbe1c 是消费循环所在例程入口（0x7cbe1c push edi、0x7cbe1d call 0x7cbec1、0x7cbe22 push 1、0x7cbe25 cmp [0xb78204],edi），静态直接调用者 4 条：0x7cbde4、0x7cbdf5、0x7cbe04、0x7cbe13（后三者为薄包装 0x7cbddc/0x7cbded/0x7cbdfe/0x7cbe0d）。审计列出更上层调用者 0x6bd718、0x6bd92f、0x6bdaf4、0x6bdc8c、0x6bdd29、0x6be1b0、0x6bec51、0x7cd8f3、0x7cd912、0x7d4ad8、0x7dc70c，主会话未逐条复算该上层清单，故仅记为审计线索、不作事实。运行期是否触发与何时触发：UNDETERMINED，留 win-main。

卡 B 寄存器传播命题的核心部分经复算成立：0x7c9712 push [0xb78bc0] 的值仅作 0x7c9718 call 0x7d107d 的栈参数；0x7c9761 mov [0xb78bc0],eax 的 eax 来自 0x7c9745 call 0x7d0f45 返回值；0x7c9776 mov [ecx],eax 的 ecx 为尾指针派生写地址而非数组基值。0x7d107d 入口前 24 条仅一条 call dword ptr [0x7e12a0]（绝对内存间接、另一张表）与 4 条直接 call，无 call [reg]。这些只覆盖 0x7c970c 登记函数自身，不覆盖 0x7cbe1c 消费循环，故“登记函数内无消费”与“数组消费点存在于 0x7cbe73”可同时成立。

## 四、子代理与跨家族审计（规则 D 复算）

- free 卡 1301（R293AQ-A）申请 80 轮：独立复算九表矩阵、严格口径 call [reg+disp] 对表槽 0 命中、四个装载点上下文、0x40d1bc 写链；报告与 summary.json 落盘，末尾 DONE。实际轮次未回收（wait 轮询超时），不编造数字。
- free 卡 1302（R293AQ-B）申请 80 轮：独立复算 0x7c970c 与 0x40d190 区间、23547 间接调用形态分布（reg_plus_disp 15747 / absolute 4212 / pure_reg 824 / scaled_index 391 / other 2373）、端点命中 0、寄存器传播分析；报告与 summary.json 落盘，末尾 DONE。实际轮次未回收（wait 轮询超时）。其基本传播事实成立，但“消费点静态不可定位”总括被审计 REFUTED。
- audit 卡 1303（deepseek）申请 50 轮：报告落盘、末尾 DONE。三项核心 CONFIRMED：九表对齐与槽矩阵、严格 bracket 计数 0、0x87f7e8 两处间接调用；一项 REFUTED：卡 B“消费点不可定位”（反例 0x7cbe73 call eax）；一项 UNDETERMINED：运行期触发条件与六项覆写槽消费形态。审计报告写于执行卡落盘前的中间快照，其“cardA/cardB 目录为空”为时点效应，实际两卡最终均有产物。
- 主会话按规则 D 独立复算：九表 identical/varying 槽集完全一致；0x7cbe56..0x7cbe7e 15 条与 call eax 逐条命中；0x87f7e8 两处 call [edx]/call [edx+0x48] 上下文命中；0x4f3f0e 近位移命中；0x7cbe1c 四个直接调用者命中。全部 CONFIRMED，audit 的 REFUTED 成立并执行订正。
- 三个 wait_subagents 轮询进程在产物落盘后仍未返回 harness 完成标记，主会话用 TaskStop 停止两个本地 Bash 轮询任务；无子代理残留进程，无 gamemd/wine 进程。无显式 OVERTIME 记录可归因于子代理本体（未回收 turn 元数据）。

## 未决项

1. 0x7cbe1c 消费循环的运行期触发时机与频率、0x87f7e8 两处间接调用运行期是否命中 0x7e1964：须 win-main。
2. 六项覆写槽 3/4/5/7/8/10 是否存在非 bracket 形态消费（先 lea 槽地址再 call、memcpy 搬移等）：本轮口径未穷尽，须下一轮静态扩展或 win-main。
3. 九张同族表的对象类型命名与 16 槽边界：维持 UNDETERMINED，不据落 .text 定名。
4. 0x7e19ac（0x7e1964+0x48 落 0x5bda80）是否属九表族邻接字段：仅邻接推断，待结构布局确认。
5. F23/F35/F24/F29 维持未收口；coverage.tsv/function_atlas.tsv 不可读禁止预估回填；86.19% 原值维持。
