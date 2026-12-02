R293AD-A 静态二进制取证执行卡。工作目录 /home/t628/projects/ra2-campaign-forge。禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。请申请 80 轮，用一条 Python 命令一次输出全部证据，并落盘报告与 JSON。所有文本禁止反引号。

防 OOM 硬红线：严禁对整段 .text 开 capstone detail=True 一次性 disasm。全段线性扫描只能用 disasm_lite 或不超过 64KB 分块流式迭代并及时释放；仅对命中地址单独开 detail=True。后台命令带 timeout，收口确认无孤儿。

背景：gamemd.exe 为 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text 线性映射 VA 减 0x400000 等于文件偏移。全量反汇编 TSV 为 _r281_lead/insn.tsv，四列 地址 TAB 字节hex TAB 助记符 TAB 操作数，地址无 0x 前缀。上一轮已闭合：0x42ac00 的两个直接调用者 0x5671a5 与 0x6851a7，call 前 ecx 最后定义均为 mov ecx,0x87e8b8；第一个栈参数分别为 0x56719f push ecx（ecx 来自 0x567196 lea ecx,[esi+0xec]）与 0x685197 push 0x87f8d4。主会话先导扫描发现：TSV 中操作数或字节含 0x87e8b8 的指令共 28 条，含 0x87f8d4 的仅 2 条，其中 0x68554f 为 mov dword ptr [0x87f8d4],eax；0x567110 的直接 call 有 0x567092/0x5670e2 两条，0x685120 的直接 call 有 0x67e685 一条。

目标问题：0x87e8b8 与 0x87f8d4 这两个被调用者作为 this 或栈参数引用的 .data 零填充区常量地址，能否在静态镜像中找到初始化写入链或上层对象构造路径？区分观察：以 TSV 为权威对两个地址做全量引用扫描，区分 mov ecx,imm 的 this 传递、push imm 的参数传递、mov [imm],reg 的写入、mov reg,[imm] 的读取；检查写入指令所在函数是否有前序 ret 边界，以及 0x87f8d4 的唯一写 0x68554f 与调用者 0x685120 是否同函数。若只有 this 装载而无任何初始化写，必须明确写静态未决，不得推断对象类型或字段名。

任务 A（一条命令完成）：
A1 用 hashlib 复核 EXE 与 TSV 的 sha256 和 TSV 行数；python3-pefile 复核节表，输出 0x87e8b8 与 0x87f8d4 落在哪个节、虚拟大小、raw 大小、对应文件偏移是否在 raw 范围内。
A2 全 TSV 扫描所有操作数或字节含 87e8b8 或 87f8d4（小写）的指令，按地址、字节、助记符、操作数、分类输出全部；分类限定为 this_load（mov ecx,imm）、param_push（push imm）、mem_write（mov [imm],reg 或 mov [imm],imm）、mem_read（mov reg,[imm]）、other。对每类计数。
A3 对 0x68554f 所在函数（向前找最近 ret 得入口，向后找 ret 得出口）输出区间全部 TSV 指令，给出 eax 在 0x68554f 之前的最近定义，判断该函数是否也是 0x685120 所在函数（同一入口则为同一函数）。
A4 对 0x567110 的两个直接调用者 0x567092 与 0x5670e2、0x685120 的直接调用者 0x67e685，分别输出其函数入口（向前找最近 ret）与调用点前后 6 条 TSV 指令；检查这三个上层函数内是否出现 mov ecx,0x87e8b8、lea 目标含 0xec 或对 [esi+0xec] 的写。用 E8 rel32 回算确认三个 call 目标。
A5 对 0x87e8b8 和 0x87f8d4 的裸字节在 EXE 中全局搜索小端 dword（b8 e8 87 00 与 d4 f8 87 00），统计出现次数并按节归属分布；TSV 出现次数与裸字节出现次数分开列，不混用口径。
A6 正负控：正控 0x5671a0 与 0x68519c 字节必须是 b9b8e88700；正控 0x685197 字节必须是 68d4f88700；正控 0x68554f 字节必须是 a3d4f88700；负控 0x87e8bd 操作数在 TSV 应零命中。所有数字先实测再填，禁止预估。

输出：把全部证据、命令、正反控结果写入 _r293/r293ad/cardA/report.txt（纯文本无反引号）；机器可读结论写入 _r293/r293ad/cardA/summary.json（UTF-8 无反引号），字段至少包括 exe_sha、tsv_sha、tsv_lines、addr87e8b8_section、addr87f8d4_section、ref87e8b8_count、ref87f8d4_count、write87f8d4_sites、callers_of_567110、callers_of_685120、same_function_68554f_685120、raw_dword_87e8b8_count、raw_dword_87f8d4_count、pos_control、neg_control、self_test_pass、self_test_fail。禁止预估数字。
