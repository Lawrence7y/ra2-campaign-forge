# 卡 R293AQ-B · 0x7c970c 数组装载链的寄存器传播与间接消费点检验

## 角色
执行员（exec），申请 80 轮。

## 待答问题与区分观察
问题：R293AP 已证 0x40d1b0 经 0x7c978a 登记到由 0xb78bc0 与 0xb78bbc 界定的数组，并在 0x7c9712 与 0x7c9778 装载端点与推进游标，但消费点静态不可定位。本卡独立检验：沿 0x7c970c 的装载链，寄存器与栈传播能否在静态 TSV 中收敛到某个确定的 call 寄存器间接或 jmp 寄存器间接消费点？
区分观察：若从 0x7c9712 装载的 dword ptr [0xb78bc0] 出发，能在 0x7c970c 函数体内或跨函数传播中，用 TSV 的寄存器读写序列唯一收敛到一条 call [reg] 或 call [reg+disp]，则列出完整传播链与 VA；若存在多个候选且无法确定收敛，或根本无 call 寄存器间接引用该装载值，则只能定性为静态登记去向可见、消费点静态不可定位，不得宣称运行期触发路径已闭合。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，地址升序，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 0x7c970c 区间关键指令：0x7c9712 push dword ptr [0xb78bc0]；0x7c9718 call 0x7d107d（裸字节 e860790000）；0x7c9761 mov [0xb78bc0],eax；0x7c9772 mov eax,[esp+8]；0x7c9776 mov [ecx],eax；0x7c9778 add dword ptr [0xb78bbc],4（裸字节 8305bc8bb70004）。
- 0xb78bc0 操作数级引用 10 条：7c9712/7c971d/7c973f/7c975b/7c9761/7c97a9/7c97b7/7c97c0/7cbe56/7cbe78；0xb78bbc 6 条：7c9724/7c9755/7c976c/7c9778/7c97c5/7cbe5f。全部为内存形式，call/jmp 操作数 0 条。
- 背景规模：TSV 中助记 call 或 jmp 且操作数含方括号共 23547 行（R293AP 主会话复算），但无任何一行操作数含 0xb78bc0 或 0xb78bbc。

## 任务（一次命令产出全部证据）
1. 只读复算 EXE 与 insn.tsv 的 SHA256、TSV 行数、pefile 段表；确认 0xb78bc0 与 0xb78bbc 落在 .data BSS 式未初始化区（VirtualSize 内超 SizeOfRawData，文件内无字节）。
2. 一次流式扫描 insn.tsv，输出 0x7c970c 到 0x7c97c8 区间全部指令行（VA、裸字节、助记、操作数），并输出 0x40d190 到 0x40d1c8 区间全部指令行，标注其中的 call、jmp、push、pop、mov 寄存器与 mov 内存。
3. 独立做寄存器传播静态分析：从 0x7c9712 装载的数组基值出发，按 TSV 顺序追踪 eax、ecx、edx、esi、edi 与 esp 相关读写，列出在 0x7c970c 函数体内该值的每次使用；检查 0x7c9718 的 call 0x7d107d 返回后 eax 是否成为 0x7c9761 的写入值，以及 0x7c9776 的 ecx 来源。给出能否唯一收敛到某个 call 寄存器间接的判断。
4. 对全部 23547 条 call/jmp 寄存器间接行，统计操作数形态分布（仅方括号寄存器、寄存器加位移、带缩放索引等），并筛选其中操作数含 b78bc0 或 b78bbc 文本的行，预期为零。检查 0x7d107d 函数入口起前 24 条指令，看是否出现 call [reg] 并列出 VA。
5. 将结果与未决项写入 _r293/r293aq/cardB/report.txt 与 summary.json，不改仓库既有文件。

## 纪律
只读静态取证。不启动 gamemd.exe、不动态采样、不整段 detail 反汇编，全段扫描只用流式 TSV 与分块裸字节扫描。所有数字实测，不预估；不给函数定名或把启发式当事实。一个 python3 here-doc 完成检索、统计、校验、正负控。产物只写 _r293/r293aq/cardB/。最后一行 DONE。
