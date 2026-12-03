# 卡 R293AP-A · 静态本体：数组端点全引用分类与间接消费点搜索

## 角色
执行员（exec），申请 80 轮。

## 待答问题与区分观察
问题：R293AO 已证 0x40d1b0 经 push 0x40d1b0 与 call 0x7c978a 登记到由 0xb78bc0/0xb78bbc 界定的数组并推进游标。该数组的消费点能否在静态 TSV 中定位为操作数级 call/jmp，还是全部引用都只是地址装载与游标推进？
区分观察：若 0xb78bc0/0xb78bbc 的全部 10/6 条 TSV 引用均为 push、mov、add、cmp 等非调用操作数，且无任何 call 或 jmp 指令直接引用这两个端点，也不能从这些指令追溯到确定的间接调用点，则只能定性为静态登记去向可见、消费点不可静态定位；若出现 call [0xb78bc0] 或能由装载链唯一确定某 ff /2 调用点，则须列出 VA、裸字节与完整链。

## 任务（一次命令产出全部证据）
1. 只读复算 EXE 与 insn.tsv 的 SHA256、TSV 行数、pefile 段表；按 ImageBase 与节 VirtualAddress 正确换算 VA 到文件偏移，验证 0xb78bc0/0xb78bbc 所在节与原始字节。不得用 VA 减 0x400000 加固定 0x1000 的错误公式。
2. 一次流式扫描 insn.tsv，输出操作数含 0xb78bc0 或 0xb78bbc 的全部行（地址、裸字节、助记、操作数），按助记分类统计，逐条判断是否 call 或 jmp 操作数。另在 .text 原始字节中流式统计 imm32 小端 b78cbc00 与 bcb78b00 的出现次数与 VA，验证与 TSV 计数是否一致。
3. 对 0x7c970c 的 0x7c9712 至 0x7c9778 区间输出全部指令行，按字节解析区间内每条 E8/E9 的目标，列出 VA、裸字节、助记、目标；确认 0x7c9718 的 call 目标与 0x7c9778 的 add 操作数。
4. 在 TSV 中搜索助记 call 或 jmp 且操作数为寄存器间接形式含方括号的全部行，统计总数作为背景规模；再筛选操作数文本直接含 b78bc0 或 b78bbc 的调用跳转行，预期为零。给出正负控：已知直接 call 0x7c978a 计数应为 336；随机 imm32 0xdeadbeef 在 EXE 裸字节计数应为零。
5. 将结果与未决项写入 _r293/r293ap/cardA/report.txt 与 summary.json，不改仓库既有文件。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，每行 地址 TAB 裸字节 TAB 助记 TAB 操作数，VA 升序，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 主会话复算 _r293/r293ap/lead_recalc/report.json 给出 0xb78bc0 TSV 10 条、0xb78bbc 6 条、.text 裸 imm32 各 10/6、call/jmp 直接引用数组端点 0、0x7c978a 直接 caller 336、0xdeadbeef 裸字节 0，必须独立复算不可照抄。

## 纪律
只读静态取证。不启动 gamemd.exe、不动态采样、不整段 detail 反汇编，全段扫描只用流式 TSV 与分块裸字节扫描。所有数字实测，不预估；不给函数定名或把启发式当事实。一个 python3 here-doc 完成检索、统计、校验、正负控。产物只写 _r293/r293ap/cardA/。最后一行 DONE。
