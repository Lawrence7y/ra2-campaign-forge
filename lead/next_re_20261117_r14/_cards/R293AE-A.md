# 卡 R293AE-A · 静态本体：0x87e8b8 的 28 处 this 装载按调用目标聚类

## 角色
你是执行员（exec）。只读取证，不得改仓库既有文件；产物只写 _r293/r293ae/cardA/。
可用输入：gamemd.exe、_r281_lead/insn.tsv、capstone、pefile。单条 python3 here-doc 一次性完成检索+统计+校验，禁止拆成逐条单点命令。严禁整段 .text detail 反汇编；只用 TSV 与 <=64 字节窗口的 capstone detail。

## 目标问题
0x87e8b8 全 TSV 有 28 条 mov ecx,0x87e8b8，均为 this 装载且无初始化写链。按紧随其后的 call 目标聚类后，能否把其中 1-2 簇追到具体函数入口或虚表引用，从而得到可复算的地址+字节+交叉引用证据？不推断运行期对象类型。

## 已知锚点（须独立复核，不得盲信）
- EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行；ImageBase 0x400000。
- 28 处地址：40afa0 40afc0 4cbc2c 4d3c97 4d43fc 4d4722 4d4823 4d48de 4d48fe 4d4a59 4d6799 4d6845 4dcda3 504b61 504da9 52230f 5671a0 56721a 581f77 584d86 584e2b 587e76 587efc 587f6c 587fe4 64d646 68519c 7460d8。
- 后继 call 目标初查：0x42a6d0 一次、0x42c900 两次、0x42d170 十四次、0x42ac00 两次、0x42c1c0 四次、jmp 0x42a900 一次、其余间隔指令或无直接 call。
- 0x42ac00 两调用者 5671a5/6851a7 已闭合；本卡重点做 0x42d170 簇与 0x42c1c0 簇。

## 交付项（全部在一条命令内输出）
A1 复核 EXE/TSV sha256、行数、PE ImageBase 与节表；0x87e8b8 的 28 条引用全部为 b9b8e88700 mov ecx 且在 .text。
A2 对 28 个地址逐个读取后继 4 条 TSV 指令，解析 E8 rel32 与 E9 rel32 目标，输出聚类表：call/jmp 目标 -> 装载地址列表 -> 计数。明确无直接 call 的少数站点。
A3 对 0x42d170 与 0x42c1c0 两个目标函数：用 TSV 逐指令输出函数体（到 ret）内的 call 目标清单、mov 写内存站点、对 [ecx+imm] 或 [esi+imm] 的读取；若存在 ff /8? 间接虚调用，列出调用点与前置 mov ecx/[reg] 装载。
A4 裸字节口径独立复核：b9b8e88700 在 EXE 出现 28 次且都落在 .text；对 0x42d170、0x42c1c0 函数入口各取前 16 字节打印 hex；capstone 单点精解这两个入口的前 4 条指令。
A5 正反控：正控 0x40afa0 字节 b9b8e88700、E8 回算 0x40afa5 目标 0x42a6d0、0x5671a5 目标 0x42ac00；负控 0x87e8bd 操作数 TSV 零命中、0x40af26 ret 字节 c3 不是 call。所有控制用实际字节/TSV 验证并给出 PASS/FAIL。
A6 输出 summary.json，含 sha、计数、聚类字典、A5 控制 PASS/FAIL 与 self_test_pass/fail。

## 纪律
- 数字先实测再写，禁止按本卡锚点回填。
- 若某项证据不足，明确写静态未决及缺失证据，不推断类型或运行期对象。
- 产物：_r293/r293ae/cardA/report.txt 与 summary.json。最后一行输出 DONE 与实际轮次（如已知）。
