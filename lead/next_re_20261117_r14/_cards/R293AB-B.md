工作目录 /home/t628/projects/ra2-campaign-forge。你是静态二进制取证执行员，禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。所有文本无反引号。请申请 80 轮，用一条 Python 命令一次输出全部证据，并落盘报告与 JSON。

背景：gamemd.exe 是 ra2bench/gamemd.exe，ImageBase 0x400000，VA 减 0x400000 是文件偏移。全量反汇编 TSV 是 _r281_lead/insn.tsv，四列 地址 TAB 字节hex TAB 助记符 TAB 操作数。R293AA 已证 0x42ac00 是函数入口，42ac52 mov eax,[esp+0xc] 取参数对象，42ac56 mov ecx,[eax+0xc]、42ac59 mov edx,[eax+8]、42ac5c lea eax,[ecx+edx+1]、42ac60 mov [0x89c2dc],eax，dim=[obj+0xc]+[obj+8]+1。该函数有两个直接调用者 0x5671a5 与 0x6851a7（E8 rel32 证据），但其上层语义与参数对象来源未展开。字段名静态不可判，禁止自称动态类型。

任务 B（两个直接调用者与对象字段写入来源）：
B1 用 python3-capstone 对 VA 0x567000..0x567400 和 0x684e00..0x685300 分别小区间 detail=True 线性反汇编（每段不超过 1KB，禁止整段 .text detail 展开），定位 call 0x42ac00 的精确地址与字节（确认 0x5671a5/0x6851a7；若地址错则订正），输出调用点前后各 30 条指令的完整地址 字节 助记符 操作数。重点标出调用前给栈参数 [esp+0xc] 或 push 传参的寄存器/对象来源链（例如 lea eax,[esi+..]、mov [esp+..],eax）。
B2 对每个调用者，从其函数入口（向前找最近 ret 后的对齐或 prologue push ebp / push ebx / sub esp）到调用点，输出指令总数、入口地址、调用前最后一次写参数寄存器或栈槽的地址与指令；判断参数对象来自本函数已分配对象、来自其他函数返回 eax，还是来自全局指针。只陈述可复算的地址与偏移，字段名未证则写静态未决。
B3 在 insn.tsv 中，对对象偏移 8 与 0xc 的写入指令做一次统计：筛选助记符 mov 且操作数形态寄存器写入 [reg+8] 或 [reg+0xc]（例如 c7 40 08 imm32、89 48 08、89 50 0c），在 0x42ac00 函数区间与两个调用者函数区间分别计数；再对全 TSV 统计这两个位移作为写目标的指令总数（按 disp 文本 8 与 0xc 且非栈寄存器 esp/ebp 排除栈帧），给出前 20 条地址。禁止把这些位移等同于具体字段类型。
B4 正负控：正控 TSV 中必须能检索到 42ac52 的 mov eax,[esp+0xc]；负控 0x42ac00 的直接调用者中不应把 0x42ac75 的 push edi 误计为 call（该处字节 57）。输出全部计数与订正。

输出：把全部证据、命令、正反控自测结果写入 _r293/r293ab/cardB/report.txt（纯文本无反引号）；机器可读结论写入 _r293/r293ab/cardB/summary.json（无反引号 UTF-8），至少字段 callers_verified、caller_entry_1、caller_entry_2、call_context_1、call_context_2、param_source_1、param_source_2、writes_8_in_func、writes_c_in_func、writes_8_global、writes_c_global、pos_control、neg_control、self_test_pass、self_test_fail。禁止预估数字。