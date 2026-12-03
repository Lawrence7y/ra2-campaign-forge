# R296 静态本体 · S1/S3 比较寄存器 CFG 到达定义与迭代回路

## 身份
你是执行员。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料 _r281_lead/insn.tsv（sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）。禁止启动 gamemd.exe，禁止对整段 .text 开 detail=True 一次性反汇编，禁止动态取证，禁止碰门禁脚本或 re-tool 源码。一次 python3 脚本输出全部证据，禁止逐条命令试探。申请 80 轮。

## 背景
R296c 确认 S2 0x7d0f9a 的 esi 在 0x7d106b jne 0x7d0f75 回路中被 0x7d0fee/0x7d1040 的 and esi,0xfffffff0 改写，CFG 迭代数据流给出 3 个到达定义（0x7d0f60、0x7d0fee、0x7d1040），不是线性 last-write-wins 的 1 个。本卡把同一方法应用到 S1（0x7c9473 cmp esi,[0x87c584]，函数 0x7c946e 起）与 S3（0x7d339b cmp ebx,[0x87c584]，函数 0x7d3374 起），检验二者是否存在类似的回路改写。

## 问题与假设
Q1：S1 中 esi 在 0x7c946f mov esi,[esp+8] 之后、0x7c9473 比较之前是否存在后向边导致回路重定义？H1 无回路（比较寄存器单一到达定义 0x7c946f）；H2 有回路与额外到达定义。
Q2：S3 中 ebx 在 0x7d3383 mov ebx,esi 之后、0x7d339b 比较之前是否存在回路改写 ebx？已知 0x7d33e9 jmp 0x7d3394 是后向边但目标在 0x7d3383 之后。H1 ebx 单一到达定义 0x7d3383，后向边不重定义 ebx；H2 存在回路改写 ebx 使其有额外到达定义。

## 一次脚本输出要求（全部写进 _r296/cardA/result.txt）
1. 语料 sha256、行数、PE sha256；正反控：见下。
2. S1 函数窗口 [0x7c946e,0x7c94bb]、S3 函数窗口 [0x7d3374,0x7d33fb] 内所有跳转指令（助记符以 j 开头或 loop），列出来源地址、目标地址、是否后向（目标 <= 来源）、目标是否落在各自 def 与 cmp 地址之间。
3. 对每个函数窗口做简单 CFG 数据流的 reaching-definition 分析：节点为指令，边为顺序流和跳转目标；源定义集合为 S1 {0x7c946f mov esi,[esp+8]}、S3 {0x7d3383 mov ebx,esi}；遍历所有写目标寄存器（S1 esi，S3 ebx）的指令，计算到达 cmp 地址 0x7c9473 / 0x7d339b 的定义集合。输出每个到达定义的地址和指令文本，集合大小。
4. 对 S1 与 S3 的 cmp 指令读出的寄存器与比较字面量做 PE 原始字节核验：0x7c9473 起 12 字节、0x7d339b 起 12 字节，以及各自 +1 地址作为负控（字节必须不同）。用 pefile 或 struct 计算 PE 文件偏移（ImageBase 0x400000，区块对齐需实测），不要硬编码偏移。
5. 自测正控：用 S2 窗口 [0x7d0f45,0x7d1078] 对 esi 跑同一分析，必须复现 R296c 的 3 个到达定义 {0x7d0f60,0x7d0fee,0x7d1040}；若复现失败，报告失败而不是调参。
6. 自测反控：用一个没有后向边且寄存器显然没被改写的窗口（S1）跑分析应得 1 个到达定义；如果 S1 也出现 >=2，需逐条列出后向边与写指令证明来源。
7. 结果摘要行格式：Q1 H1/H2 + 证据计数；Q2 H1/H2 + 证据计数；SELFTEST_S2 3/3 或失败；NEG_CONTROL PASS/FAIL。

## 纪律
所有产物 LF-only、零 CR、零反引号。脚本文件 _r296/cardA/evidence.py，结果 _r296/cardA/result.txt，摘要 _r296/cardA/SUMMARY_A.md。脚本内维护 sha256 链，每 emit 一行更新链，末尾输出 CHAIN_SHA256。数字先实测再填，禁止预估。完成后一次答复给出文件路径与摘要行，不要逐条命令回报。
