# 卡 R293AM-A · 静态本体：家族虚表窗口的 vptr 装载/写点独立取证

## 角色
执行员（exec），申请 80 轮。

## 待答问题与区分观察
问题：R293AL 发现 .rdata 家族窗口 0x7edff4、0x7f10d4 等与 0x7e195c 基表仅部分槽重合。这些家族窗口是否有独立的 vptr 装载点或对象初始化写点，表明是独立对象族，还是仅为同表的别名数据？
区分观察：若家族窗口地址的 imm32 小端字节（f4df7e00 / d4107f00）在 .text 出现于 c705/c783/c785/c786 类写点或 b9/b8 类 mov reg,imm 装载，且写点位于与 0x40d295/0x40d29b 不同的函数段，则独立族有静态证据；若全部零命中，只能标 DATA ONLY，禁止推断对象类型。

## 任务（一次命令产出全部）
1. 只读复算 EXE 与 insn.tsv 的 SHA256、TSV 行数、pefile 段表三项；打印 0x7e195c 32 槽原始 dword 与先前已知 0x87f7e8 槽 18/19/23/24/26/28 号，作为基线一致性检查。
2. 一次流式扫描 insn.tsv：对 R293AL 列出的家族窗口起始地址集合（从 _r293/r293al/cardA 的 summary.json/report 提取全部 .rdata 聚类窗口起始 VA；若文件不存在则用 0x7edff4、0x7f10d4）中的每个地址，统计其 imm32 小端字节在裸字节列的出现总数与按段分类；列出每条命中的 VA、地址、裸字节、助记、操作数全文。特别标注 c705/c783/c785/c786 写点、b8-bf mov reg,imm 装载、以及 c7 44 / c7 45 类栈写。
3. 对命中写点，按 VA 前后 40 条 insn.tsv 行输出上下文（地址 助记 操作数），判断是否为对象初始化 vptr 写；同时与已知 0x40d295/0x40d29b 写点（立即数 5c197e00）做地址距离与 ecx 装载画像对比。
4. 正负控：正控至少 8 条（两个 SHA256、TSV 行数、三段段表、0x7e195c 表 32 dword、已知槽号、已知 c705 5c197e00 写点计数）；负控至少 4 条（一个非对齐窗口地址零命中、0x7e195d 非槽起始、一个随机地址零命中、一个只有数据用途无写点的窗口）。
5. 输出 _r293/r293am/cardA/report.txt 与 summary.json（每任务 key、数字、窗口写点列表、上下文、正负控、未决项），不得改仓库既有文件。

## 输入
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 基准 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv（每行 地址 TAB 裸字节 TAB 助记 TAB 操作数，VA 升序），sha256 基准 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 段表 .text VA 0x401000 raw 0x1000 size 0x3e0000；.rdata VA 0x7e1000 raw 0x3e1000 size 0x31000；.data VA 0x812000 raw 0x412000 size 0x6c000。
- 上轮证据 _r293/r293al/EVIDENCE_R293AL.md、_r293/r293al/cardA/summary.json、_r293/r293ak/EVIDENCE_R293AK.md；必须独立复算，禁止照抄数字。

## 纪律
只读静态取证。不启动 gamemd.exe、不动态采样、不整段 detail 反汇编，所有全段扫描用流式 TSV 或原始字节扫描。所有数字实测，不预估；不给函数定名或把启发式当事实。一个 python3 here-doc 完成检索、统计、校验、正负控。产物只写 _r293/r293am/cardA/。最后一行 DONE。
