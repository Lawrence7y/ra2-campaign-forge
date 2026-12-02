# 卡 R293AG-AUDIT · 跨家族只读审计（audit，不执行写入）

## 角色
审计员（audit）。只读复核，不得修改 _r293/ 下任何既有文件、不得写仓库文件；允许在 /tmp 写临时脚本并用后删除。用一条 python3 here-doc 一次性复算全部结论，禁止逐条命令磨轮次。请申请 50 轮。

## 复核对象
两张执行卡产物：
- _r293/r293ag/cardA/report.txt 与 summary.json（任务 1260）
- _r293/r293ag/cardB/report.txt 与 summary.json（任务 1261）
权威输入：gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）、_r281_lead/insn.tsv（sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000）。

## 复核项（每条给 CONFIRMED / REFUTED / PARTIAL 及实测数字）
C1 两卡是否越界：未启动 EXE、未动态采样、未整段 detail 反汇编、只写各自目录、无孤儿进程声明。
C2 0x42d170 循环体复算：0x42d175=8bd9、0x42d182=8d7374、0x42d18a=8b06、0x42d18c=8bce、0x42d18e=ff500c、0x42d191=83c618；循环中除 [esi] 外是否有 [esi+disp] 内存操作数。cardA 若声称 0x42d170 直接 caller=0，独立复算 E8 rel32 回算与操作数文本两路，给出正确总数（主会话已实测 18 处，样例 0x4d3c9c e8cf94f5ff -> 0x42d170）。
C3 cardA task3 报 [reg+0x74] 全 TSV 引用 479 条、lea 190 条、外部写 118 条，独立抽样复算：至少验证 0x409c78 c7467403000000 mov [esi+0x74],3 是真实写，以及 0x42d182 的 lea 是否计入 190；判断这些外部写是否可能是 0x42d170 的 0x18 步长数组同一对象（只给静态结论）。
C4 0x87f7e8 引用：cardA 报 3698 条、mov ecx,imm 3691 条、mov [0x87f7e8],imm 写 1 处值 0x7e1964；独立复算总数、写链地址 0x40d1b2 字节 c705e8f7870064197e00，并判断是否可确认它是 [this+0x74] 元素初始化源。
C5 0x87f810：cardB 报 TSV 引用恰 2 处（0x42a624/0x42c1c3）、无静态写链、落在 .data raw 零填充区；独立复算 data_raw_end（注意 VA 需加 ImageBase 0x400000，raw_end VA=0x87e000）、imm32 10f88700 计数、0x87f85c 是否为真实尺寸槽（sub eax,ecx 后 [eax+ebp] 等价），给出结论。
C6 0x42a624 入口性质：cardB 报无 E8/E9 rel32 指向它、唯一入口是 0x42a611 js 0x42a624（0x42a5b0 尾部条件分支）；独立复算 E8/E9 目标计数与 0x42a611 字节 7811，判断 cardB 是否 REFUTED。
C7 三数组结构：独立复算 0x42c1e5=c1e002、0x42c21c=c1e102、0x42c253=c1e202（三处 shl reg,2 元素宽 4）、0x42c278=83c604、0x42a675=83c504（步长 4）、三清零写 0x42c1fe/0x42a653/0x42a65a/0x42a660 字节；核对 cardB 是否把 0x42c2a1 c1e005 误归循环（它在 ret 0x42c285 之后）。
C8 正反控逐条独立 PASS/FAIL：主会话 lead_recalc.py 得 83 PASS/0 FAIL，锚点覆盖 0x42d175/0x42d182/0x42d18a/0x42d18e/0x42d191/0x42d200/0x42d202/0x42d204/0x42c1c3/0x42c1c8/0x42c1cb/0x42c1fe/0x42c278/0x42a624/0x42a62a/0x42a675/0x40d1b2 与负控 0x42d18f/0x42d192/0x42c1c4/0x42a625/0x42d205；独立验证其中至少 10 条。
C9 两卡 summary.json 数字与 report.txt 一致性：若 cardA 初始 summary 报 caller=0 而 report 后续修订为 18，列出具体差异与正确数据；若某条卡面声称数字与实测不符，逐条列出。

## 输出
写 _r293/r293ag/audit/report.txt 与 report.json，每条 C1..C9 给判定与实测数字，最后一行 DONE。禁止预估数字，禁止照抄卡面。
