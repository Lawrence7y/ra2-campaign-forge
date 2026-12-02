# 卡 R293AE-B · 静态本体：0x685120 上层调用者 0x67e685 对象源与相邻清零语义

## 角色
你是执行员（exec）。只读取证，不得改仓库既有文件；产物只写 _r293/r293ae/cardB/。
可用输入：gamemd.exe、_r281_lead/insn.tsv、capstone、pefile。单条 python3 here-doc 一次性完成检索+统计+校验，禁止拆成逐条单点命令。严禁整段 .text detail 反汇编；只用 TSV 与 <=64 字节窗口的 capstone detail。

## 目标问题
0x68554f 对 0x87f8d4 写入 eax（最近定义 0x685542 xor eax,eax），函数 0x685120 的唯一直接调用点是 0x67e685。该调用点的对象源能否从 TSV 静态收敛到具体对象或虚表？相邻 dword 清零是否确实是一组连续清零写？

## 已知锚点（须独立复核，不得盲信）
- EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行；ImageBase 0x400000。
- 0x67e674 mov ecx,[eax]；0x67e676 push ebp；0x67e677 push eax；0x67e678 ff5110 call [ecx+0x10]；0x67e67b push 0xb0c110；0x67e680 call 0x6cf230；0x67e685 call 0x685120。
- 0x685542 xor eax,eax；0x68554f mov [0x87f8d4],eax；随后 0x685554/0x68555a/0x685560 对相邻 dword 写 0。
- 0x87f8d4 在 .data 虚拟区零填充区，超 raw 末尾，静态不可推断运行期类型。

## 交付项（全部在一条命令内输出）
B1 复核 EXE/TSV sha、行数、ImageBase 与节表；0x67e674..0x67e694 的 TSV 原始指令逐条打印。
B2 从 0x67e685 向上在 TSV 中回溯至函数入口（以 push ebp / mov ebp,esp 或 ret 边界为界，输出实际找到的入口地址），列出 eax/ecx 的最近定义点；对 eax 追踪 mov eax,[esp+imm] 的栈参数来源，判断是否静态可收敛。若只能追到 caller-provided 参数，明确记静态未决。
B3 复核 0x685120 函数体内对 0x87f8d4 及周边地址的写序列：列出 0x685542..0x685570 每条指令，标注哪些是立即数 0 的 dword 写、哪些是读；输出这些目标地址在 EXE 裸字节中的 imm32 出现次数（单独口径）。
B4 对 0x685120 的直接调用者做全 TSV E8 扫描，确认恰为 0x67e685 一处；对 0x6cf230 入口前 16 字节与 0x67e678 的 ff5110 做 capstone 单点精解，说明 0x67e678 是虚调用而 0x67e685 是直接调用。
B5 正反控：正控 0x67e685 字节 e8966a0000 且 rel32 回算 0x685120；0x68554f 字节 a3d4f88700；0x685542 字节 33c0；负控 0x685550 不是 TSV 指令起始、0x87f8d5 操作数 TSV 零命中。每项给 PASS/FAIL。
B6 输出 summary.json，含 sha、函数入口地址、eax 源链结论、写序列计数、直接调用者数、控制 PASS/FAIL 与 self_test_pass/fail。

## 纪律
- 数字先实测再写，禁止按本卡锚点回填。
- 若静态证据不能区分候选解释，列已排除项与仍缺证据；不得推断运行期对象身份。
- 产物：_r293/r293ae/cardB/report.txt 与 summary.json。最后一行输出 DONE 与实际轮次（如已知）。
