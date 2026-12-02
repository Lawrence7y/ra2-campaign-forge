R293AC-A 静态二进制取证执行卡。工作目录 /home/t628/projects/ra2-campaign-forge。禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。请申请 80 轮，用一条 Python 命令一次输出全部证据，并落盘报告与 JSON。所有文本禁止反引号。

防 OOM 硬红线：严禁对整段 .text 开 capstone detail=True 一次性 disasm。全段线性扫描只能用 disasm_lite 或不超过 64KB 分块流式迭代并及时释放；仅对命中地址单独开 detail=True。后台命令带 timeout，收口确认无孤儿。

背景：gamemd.exe 为 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text 线性映射 VA 减 0x400000 等于文件偏移。全量反汇编 TSV 为 _r281_lead/insn.tsv，四列 地址 TAB 字节hex TAB 助记符 TAB 操作数，地址无 0x 前缀。0x42ac00 函数序言从 0x42ac52 mov eax,[esp+0xc] 取参数对象，随后 0x42ac56 mov ecx,[eax+0xc]、0x42ac59 mov edx,[eax+8]、0x42ac5c lea eax,[ecx+edx+1]、0x42ac60 mov [0x89c2dc],eax。该对象的 this 指针由调用者经 ecx 传入。

目标问题：两个直接调用者传入 0x42ac00 的 this 对象，是否在调用点前可静态定位到具体lea链或栈/全局地址，从而闭合参数对象源链？区分观察：逐指令重放 ecx 的最近一次定义、push 参数 [esp+0xc] 的栈深度，以及 ecx 常量 0x87e8b8 是否可关联到已知函数入口。若源链只能在运行时确定，必须明确写出未决环节，不得推断类型或字段名。

任务 A（一次命令完成）：
A1 用 python3-pefile 与 hashlib 复核 EXE sha256、节表与 .text 线性映射；用 hashlib 复核 TSV sha256 与行数。
A2 从 TSV 读取 0x567110..0x5671a5 与 0x685120..0x6851a7 两段全部指令，按地址、字节、文本输出。对每段做局部 Capstone 线性反汇编（窗口不超过 1KB，detail=True 只用于这 1KB 窗口），与 TSV 公共地址逐条比对字节与文本；边界失步要单独标注，不得用自己的窗口覆盖 TSV 权威边界。
A3 写静态栈深度重放器：以 TSV 指令为权威，从函数入口到 call 0x42ac00，按 cdecl 约定跟踪 push/pop/add esp,imm/sub esp,imm/call 后调用者清理（若 call 前有 add esp,imm 是在本函数内已完成清理则计入）。输出 call 指令执行前 esp 相对入口的字节偏移，列出 [esp+0xc] 对应的压栈序号与指令地址。注意 0x42ac00 用 ecx 接 this，push 参数是 cdecl 第一个栈参数，其地址在 call 前 esp+4，而函数序言 push esi、mov esi,ecx、push edi 后 [esp+0xc] 对应调用者 call 前 esp+4 的第一个 push 参数；请把这个映射显式核算出来。
A4 逐指令跟踪 ecx 的最近定义：调用者 1 在 0x5671a0 mov ecx,0x87e8b8；调用者 2 在 0x68519c mov ecx,0x87e8b8。给出这两个常量地址在 TSV 中是否有函数入口特征（前一条 ret/int3 或后一条 push/mov）并列出前后各三条 TSV 指令。再检查 0x42ac00 内对 [esi+8]/[esi+0xc] 的读写指令是否只有 0x42ac56/0x42ac59 两条，在同一函数 0x42ac00..0x42acea 内计数。
A5 正负控：正控 0x42ac52 字节 8b44240c 必须是 mov eax,[esp+0xc]；正控 0x5671a5/0x6851a7 的 E8 rel32 回算必须命中 0x42ac00；负控 0x42ac75 字节 57 是 push edi 不是 call。所有数字先实测再填。

输出：把全部证据、命令、正反控结果写入 _r293/r293ac/cardA/report.txt（纯文本无反引号）；机器可读结论写入 _r293/r293ac/cardA/summary.json（UTF-8 无反引号），字段至少包括 exe_sha、tsv_sha、tsv_lines、caller1_range、caller2_range、caller1_stack_delta、caller2_stack_delta、first_push_caller1、first_push_caller2、ecx_const_addr、callee_this_write_count、pos_control、neg_control、self_test_pass、self_test_fail。禁止预估数字。