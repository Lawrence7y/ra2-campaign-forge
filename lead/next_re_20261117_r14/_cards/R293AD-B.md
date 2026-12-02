R293AD-B 静态二进制取证执行卡。工作目录 /home/t628/projects/ra2-campaign-forge。禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。请申请 80 轮，用一条 Python 命令一次输出全部证据，并落盘报告与 JSON。所有文本禁止反引号。

防 OOM 硬红线：严禁对整段 .text 开 capstone detail=True 一次性 disasm。全段线性扫描只能用 disasm_lite 或不超过 64KB 分块流式迭代并及时释放；仅对命中地址单独开 detail=True。后台命令带 timeout，收口确认无孤儿。

背景：gamemd.exe 为 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text 线性映射 VA 减 0x400000 等于文件偏移。全量反汇编 TSV 为 _r281_lead/insn.tsv。已闭合事实：调用者 0x567110 的首要栈参数来自 0x567196 lea ecx,[esi+0xec] 后 0x56719f push ecx，esi 来自 0x567113 mov esi,ecx；主会话先导确认在 0x567100..0x5671b0 内没有对含 0xec 偏移的写。0x567110 的直接调用者有 0x567092 与 0x5670e2。

目标问题：调用者 1 的 esi 来自入口 ecx，这个入口 ecx 在两个上层直接调用点能否静态收敛到具体来源（常量地址、lea 对象、栈变量、寄存器传递），从而闭合 [esi+0xec] 的上层对象身份？区分观察：对 0x567092 与 0x5670e2 两个调用点，逐指令重放 ecx 最近定义并做 E8 rel32 回算；若在调用点前 ecx 都能定值并列出可复算地址或寄存器链，则上层对象源链静态闭合；若只能追到函数形参或跨函数寄存器传递，必须明确写未决环节，不得推断动态类型。

任务 B（一条命令完成）：
B1 用 hashlib 复核 EXE 与 TSV 的 sha256 与 TSV 行数。
B2 在 TSV 中找到 0x567110 的全部直接 E8 call（先导已知 0x567092 与 0x5670e2，但必须自己扫描确认），对每处用 rel32 回算验证目标。分别向前找最近 ret 得上层函数入口，输出入口到调用点后的完整 TSV 指令列表（地址、字节、助记符、操作数）。
B3 对两个上层函数做 ecx 最近定义重放：从入口开始按顺序更新 ecx，指令形式包括 mov ecx,imm、mov ecx,reg、lea ecx,[...]、push ecx 后 pop ecx、call 后 ecx 视为未定义（除非 TSV 可证返回值固定）。在调用点输出 ecx 最近定义的地址与指令原文。若最近定义是函数入口形参（入口处 ecx 未被覆盖），必须显式标注为 caller-provided ecx 并停止推断。
B4 对两个上层函数区间统计 mov 写 [reg+0xec]、mov 写 [reg+8]、mov 写 [reg+0xc] 指令（仅写，不含读），输出计数和全部命中地址；若计数为 0 必须写零，并输出用于确认的正控（同函数内至少一条任意 mov 写内存指令，若没有就写正控不可用）。
B5 对 0x567196 lea ecx,[esi+0xec] 与 0x56719f push ecx 做 Capstone detail=True 单点精解（窗口不超过 64 字节），与 TSV 字节和文本逐条一致；对 0x567113 mov esi,ecx 同样单点精解，核对 esi 源。detail 严禁用于全段。
B6 正负控：正控 0x567092 与 0x5670e2 的 E8 rel32 回算必须命中 0x567110；正控 0x567196 字节应为 8d8dec000000；负控 0x567197 作为指令起始地址在 TSV 不应存在（除非存在独立指令，需实测列出）。所有数字先实测再填。

输出：把全部证据、命令、正反控结果写入 _r293/r293ad/cardB/report.txt（纯文本无反引号）；机器可读结论写入 _r293/r293ad/cardB/summary.json（UTF-8 无反引号），字段至少包括 exe_sha、tsv_sha、tsv_lines、callers_of_567110、upper1_entry、upper2_entry、upper1_ecx_last_def、upper2_ecx_last_def、upper1_ec_writes、upper2_ec_writes、lea_ecx_addr、lea_ecx_bytes、pos_control、neg_control、self_test_pass、self_test_fail。禁止预估数字。
