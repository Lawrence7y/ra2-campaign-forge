工作目录 /home/t628/projects/ra2-campaign-forge。你是静态二进制取证执行员，禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。所有文本无反引号。请申请 80 轮，用尽量少的命令一次输出全部证据。

背景：gamemd.exe（ra2bench/gamemd.exe）。已有全量反汇编 TSV _r281_lead/insn.tsv（1392706 行，格式 地址 TAB 字节hex TAB 指令文本，地址不含 0x 前缀）。已发现 0x42ac68 处 lea edi,[eax*4] 后连续两次 push edi 调用 0x7c8e17（HeapAlloc 封装），分配尺寸为 4*dim*dim，dim = dword[0x89c2dc]。该调用序列在 0x42ac70 附近。另有四处 0x7c8e17 调用点为 0x578e8b/0x57a0f1/0x5856e3/0x585d32（来自上一轮 R293Z）。

任务 A（0x42ac70 分配对返回指针去向）：
A1 用 python3-capstone 对 0x42ac65..0x42ad40 区间单独 detail=True 反汇编，输出每条指令地址 字节 助记符 操作数。重点标出 0x7c8e17 两次调用的返回 eax 被存到哪个寄存器或栈位置，后续如何被使用（写入循环、传给别的函数、存到全局）。给出精确指令序列。
A2 在 TSV 中从 0x42ac70 往后输出 80 条指令，找出所有对两个分配缓冲区的写循环特征（如 mov [reg+off],imm 或 rep stosd 或循环计数器）。判断这两个缓冲区是分别使用还是同一个尺寸的两个独立数组。
A3 统计 0x42ac40..0x42ad40 区间内所有 call 指令的目标地址，列出目标与调用者地址。标出其中哪些是 0x7c8e17，哪些是其他函数。

任务 B（与另外四处分配点的对照）：
B1 在 TSV 中找到 0x578e8b、0x57a0f1、0x5856e3、0x585d32 四处 call 0x7c8e17 的前 8 条指令，输出字节与文本，比对它们的尺寸计算表达式是否与 0x42ac70 一致（都是 4*dim*dim 还是不同）。给出每处尺寸表达式的代数形式。
B2 统计 0x7c8e17 在全 TSV 中被直接 call 的总数（上一轮为 2832），确认本轮新增的 0x42ac70 和 0x42ac75 是否已在其中。若总数为 2832 说明这两处已计入，给出你的复算数。

任务 C（独立证据线：0x89c2dc 写入函数是否为初始化路径）：
C1 找到 0x42ac60 所在函数入口（往前找 ret 或 int3 对齐），输出函数入口地址与函数体内所有 call 目标。若函数体内调用了 0x7c8e17 两次且写入 0x89c2dc，说明这是 Map 初始化函数。禁止猜测函数名，只陈述指令事实。
C2 在 TSV 中查找是否有其他函数写入 0x89c2dc（用字节模式 a3dcc28900 与 8905dcc28900 搜索），独立确认写指令唯一性。若唯一，说明 dim 仅在 0x42ac60 一处被设置。

输出：把全部证据、命令、正反控自测结果写入 _r293/r293aa/cardB/report.txt（纯文本无反引号），机器可读结论写入 _r293/r293aa/cardB/summary.json（无反引号，UTF-8）。summary.json 至少含字段：alloc_calls_in_func、return_ptr_dest、two_buffers_independent、other_alloc_size_exprs、total_7c8e17_calls、write_89c2dc_unique、func_entry、self_test_pass、self_test_fail。所有数字先实测再填，禁止预估。正反控自测：正控用已知 0x42ac70 call 0x7c8e17 必须被识别；负控用 0x42ac00 必须不是 0x7c8e17 调用点。