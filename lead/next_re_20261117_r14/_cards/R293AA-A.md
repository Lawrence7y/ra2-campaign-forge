工作目录 /home/t628/projects/ra2-campaign-forge。你是静态二进制取证执行员，禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。所有文本无反引号。请申请 80 轮，用尽量少的命令一次输出全部证据。

背景：gamemd.exe（ra2bench/gamemd.exe，sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）。已有全量反汇编 TSV _r281_lead/insn.tsv（1392706 行，格式 地址 TAB 字节hex TAB 指令文本，地址不含 0x 前缀）。已发现 0x42ac60 处一条唯一写指令 a3dcc28900 mov dword ptr [0x89c2dc], eax，其前置三指令为 42ac56 mov ecx,[eax+0xc]、42ac59 mov edx,[eax+8]、42ac5c lea eax,[ecx+edx+1]，随后 42ac65 imul eax,eax、42ac68 lea edi,[eax*4]、42ac70 call 0x7c8e17。

任务 A（dim 全局写入唯一性与裸字节分类）：
A1 在 _r281_lead/insn.tsv 中统计所有写 0x89c2dc 的指令（形式含 a3dcc28900 或 8905dcc28900 或 8915 等 ModRM 写内存模式），列出地址 字节 指令，断言写指令总数。同时统计读 0x89c2dc 的指令总数（mov 读与 imul 读分开），全部一次命令输出。
A2 在 ra2bench/gamemd.exe 中搜索小端字节 dc c2 89 00 的全部出现（预计 227 次），把每个文件偏移换算成 VA（用 python3-pefile 读 ImageBase 与节表，或读 _r293/sections.json），与 insn.tsv 的地址集合比对：分成 三类 已在 TSV 作为指令操作数出现 / 落在 TSV 某条指令字节内部（非操作数）/ 完全不在 TSV 地址范围（数据区或对齐）。每类给出数量与前 10 个地址。说明是否存在数据段引用。
A3 用 python3-capstone 对 0x42ac40..0x42ac80 区间单独 detail=True 反汇编，输出每条指令地址 字节 助记符 操作数 以及 是否写内存，确认 42ac60 是该区间唯一写 0x89c2dc 的指令，且 42ac60 之后 eax 被 imul 覆盖前无其他写。

任务 B（对象 eax 溯源与字段语义）：
B1 从 0x42ac56 往前在 TSV 中回溯至少 40 条指令（到 0x42ab80 或更早的函数入口），输出完整序列，标出 eax 是在哪里被赋值的（mov eax, [esp+..] 或 mov eax, ecx 或 call 返回等）。若跨到上一个 ret/int3 对齐则停止，明确函数入口地址。
B2 在 insn.tsv 中找所有 call 到该函数入口的指令（rel32 解码），列出调用者地址与数量。若该函数是虚函数（通过 vt 表间接调用），说明 TSV 中无直接 call 的证据。
B3 对 [eax+8] 与 [eax+0xc] 这两个字段，在该函数区间内以及调用者附近，找其他读写这两个偏移的指令，给出地址与指令文本，判断它们是否成对出现（典型地图尺寸结构）。禁止猜测字段名，只陈述可复算的偏移与指令。

任务 C（分配对用途）：
C1 在 0x42ac65..0x42ac90 区间输出完整指令序列，确认两个 push edi 参数传给 0x7c8e17，第二个 push 是否在 call 后再次 push 并调用别的函数。给出分配大小表达式的完整代数链（dim = A+B+1，dim2 = dim*dim，edi = dim2*4）与字节证据。

输出：把全部证据、命令、正负控自测结果写入 _r293/r293aa/cardA/report.txt（纯文本无反引号），机器可读结论写入 _r293/r293aa/cardA/summary.json（无反引号，UTF-8）。summary.json 至少含字段：write_count、write_addresses、read_mov_count、read_imul_count、raw_byte_count、raw_class_instruction、raw_class_inside、raw_class_data、func_entry、callers_count、dim_expr、self_test_pass、self_test_fail。所有数字先实测再填，禁止预估。正反控自测：正控用已知 42ac60 必须被识别为写；负控用 0x89c2dd（加一）必须零命中。