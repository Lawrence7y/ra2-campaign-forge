# 卡 R293AI-A · 静态本体：0x7e195c 第二 vptr 本体、入口与目标语义

## 角色
执行员（exec），只读静态取证。不得启动 gamemd.exe，不得动态采样，不得整段 detail 反汇编（全段线性扫描只能用 disasm_lite 或 <=64KB 分块，仅单点窗口开 detail），不得修改仓库既有文件。所有产物只写 _r293/r293ai/cardA/。用一次性 python3 here-doc 完成检索、统计、校验、正反控，禁止逐条单点命令磨轮次。请申请 80 轮。

## 输入
- EXE: ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表: _r281_lead/insn.tsv（1392706 行，字段 地址 TAB 裸字节 TAB 助记 TAB 操作数，按 VA 升序，首列无 0x 前缀）。
- 上轮证据: _r293/r293ah/EVIDENCE_R293AH.md。已知 imm32 5c197e00 共 4 处写（0x40d1bc 写 [0x884d00]、0x40d29b/0x5bda68/0x5be0b4 写 [this+0x5518]），且与 0x7e1964 同写。
- 主会话单点读：EXE raw 0x3e195c 起 128 字节为 70176d0038ab7f0040424f0030d2400040d24000d056560090d2400030df5b00b0424f0050df5b0070d2400020434f00c0dd5b00f0434f0010444f0050444f00f0424f0080444f00200a6d00b0454f0080da5b0080dc5b00a0da5b00b0da5b00a05a5600005b5600c05b56002079570060306900e0bb5600503f650090446500。必须独立读取复算，不得照抄。

## 待答问题与区分观察
问题一：0x7e195c 到底是不是一段可调用的虚表，还是数据对象/别名指针？
区分观察：若首 dword 0x7fa9b8 落 .text 且后续 16 项也全部落 .text，则 0x7e195c 是第二个代码虚表；若首 dword 落 .rdata/.data 且后续多为 0 或非代码地址，则 0x7e195c 更可能是数据对象/别名指针。给出逐项 N 与所在段，禁止预估。
问题二：若能确认为虚表，逐项能否固化目标地址、裸字节、Tsv 首指令与语义线索？
区分观察：对每项从 EXE raw 读原始 dword，检查 TSV 是否存在该 VA 行，读取首 3 条指令与 raw 前缀双路核对；对落非代码段或零的项明确标注，不强行解释为函数。

## 任务（一次命令产出全部）
1. 复算 EXE、TSV 的 SHA256 与行数；用 pefile 输出 ImageBase、.text/.rdata/.data 段 VA、raw 偏移、SizeOfRawData，确认 0x7e195c 落 .rdata、raw 偏移 0x3e195c。
2. 从 EXE raw 0x3e195c 连续读 128 字节，按小端解 32 个 dword，逐项输出槽地址、dword VA、所在段（无段落 OUTSIDE）、若落 raw 存在则读该 VA 首 16 字节 hex，并从 TSV 取首 3 条指令。另输出 0x7e195c 前 0x20 字节（0x7e193c 起）用于排除错对齐。
3. 对 32 个 dword 分类：落 .text / 落其它段 / 0 / 其它；只把落 .text 且有 TSV 首指令的项列为候选虚函数。
4. 对候选目标逐条扫描 insn.tsv 找出语义线索：是否包含 ret、call、mov [reg+disp]、对全局 0x884d00 或 0x87f7e8 的引用；函数边界用 TSV 相邻地址间隔粗略估计（注明是粗估）。不要反汇编整段。
5. 独立复算 imm32 5c197e00 的 4 处引用及 64197e00 的 4 处引用，输出两表，确认 0x40d1bc 与 0x40d1b2 是全局写，另三处是 this+0x5518 / this 首字段写。禁止把 0x7e195c 与 0x7e1964 混同。
6. 正反控：正控至少 8 条（0x7e195c raw 8 字节、首 dword 0x7fa9b8、0x40d1bc 写链字节、4 处 imm32 数、TSV 总行数、PE 段表、候选目标 TSV/raw 双路）；负控至少 4 条（0x7e195d 非槽起始、0x7fa9b9 非指令边界、0x7e1964 不等于 0x7e195c、0x884d01 零引用）。
7. 写出 _r293/r293ai/cardA/report.txt（完整证据）与 summary.json（结构化结论：每条任务 key、数字、正反控 PASS/FAIL、未决项）。最后一行 DONE。禁止预估数字，所有数字实测。

## 纪律
只读，不改任何仓库文件。不启动 EXE。不做整段 detail。无孤儿进程。一次性 python3 here-doc 产出全部证据。
