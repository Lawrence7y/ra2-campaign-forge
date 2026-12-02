# 卡 R293AO-A · 静态本体：0x40d1b2 上游调用链与 0x40d1b0 构造包装点

## 角色
执行员（exec），申请 80 轮。

## 待答问题与区分观察
问题：主会话已证 0x40d1b2/0x40d1bc 是全局实例 0x87f7e8 的双 vptr 写点，最近 ret 区间为 0x40d1a5 至 0x40d1fe，区间内 0x40d1a8 有 mov ecx,0x87f7e8 和 call 0x5bda40，随后 push 0x40d1b0 与 call 0x7c978a，但 ret 区间内没有直接 E8 caller。该双 vptr 写点究竟是一个有独立调用者的初始化函数，还是一个由 0x7c978a 以回调函数指针 0x40d1b0 间接调用的包装初始化块？
区分观察：若全 TSV 中 push 0x40d1b0 的唯一出现是 0x40d19e，且 0x40d1b0 作为 imm32 在 .text 裸字节中仅此一处，则静态只能证明该函数指针被 0x7c978a 使用，不能证明具体间接调用点；若还存在 mov reg,0x40d1b0 或 [glob]=0x40d1b0 写点，应列出全部 VA 与裸字节。反向控制：对已知 0x42d170（18 个直接 E8 caller）做同样 push 与 imm32 扫描，必须能得到非零直接调用证据而 0x40d1b0 为零。

## 任务（一次命令产出全部）
1. 只读复算 EXE 与 insn.tsv 的 SHA256、TSV 行数、pefile 段表；以 pefile 节虚拟地址与 PointerToRawData 换算 0x40d1b2/0x40d1bc 文件偏移并验证裸字节，禁止用 VA 减 0x400000 加固定 0x1000 的错误公式。
2. 一次流式扫描 insn.tsv：输出 0x40d1a5 至 0x40d1fe 区间全部指令行；对区间内每条 E8/E9 指令用裸字节小端 rel32 解析目标，列出 VA/裸字节/助记/目标；统计目标落入 0x40d1a5 至 0x40d1fe 的直接 caller 数。
3. 同一次扫描统计 0x40d1b0 作为 imm32 的全部出现：push 68b0d14000、mov reg imm32 b8-bf、c705/c703/c706/c785/c786/c7 写点，并列出全部命中行；另统计 push 0x40d1b0 的唯一性。对 0x7c978a 列出全 TSV 中直接 E8 caller 数和前 12 个 caller VA。
4. 对 0x42d170 做同样 imm32 与直接 E8 caller 统计作为正控，并统计随机 imm32 0x11111111 的零命中作为负控。
5. 输出 _r293/r293ao/cardA/report.txt 与 summary.json（每任务 key、数字、指令窗口、命中列表、正负控、未决项），不得改仓库既有文件。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 基准 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，每行 地址 TAB 裸字节 TAB 助记 TAB 操作数，VA 升序，sha256 基准 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 主会话复算 _r293/r293ao/lead_recalc/report.txt 给出窗口 0x40d1a5 至 0x40d1fe、直接 caller 0、0x40d1b2/0x40d1bc 绝对写点各 1，必须独立复算不可照抄。

## 纪律
只读静态取证。不启动 gamemd.exe、不动态采样、不整段 detail 反汇编，全段扫描只用流式 TSV。所有数字实测，不预估；不给函数定名或把启发式当事实。一个 python3 here-doc 完成检索、统计、校验、正负控。产物只写 _r293/r293ao/cardA/。最后一行 DONE。
