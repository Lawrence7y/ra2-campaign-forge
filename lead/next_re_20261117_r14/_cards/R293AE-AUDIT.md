# 卡 R293AE-AUDIT · 跨家族只读审计（audit，不执行写入）

## 角色
你是审计员（audit）。只读复核，不得修改 _r293/ 下任何既有文件，不得写仓库文件；可在 /tmp 写临时脚本，用后删除。用一条 python3 here-doc 一次性复算全部结论，禁止逐条命令磨轮次。

## 复核对象
两张执行卡的产物（执行完成后才可读）：
- _r293/r293ae/cardA/report.txt 与 summary.json（任务 1252）
- _r293/r293ae/cardB/report.txt 与 summary.json（任务 1253）
权威输入：gamemd.exe、_r281_lead/insn.tsv。

## 复核项（逐条给 CONFIRMED / REFUTED / PARTIAL 与实测数字）
C1 EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、TSV sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e、1392706 行、ImageBase 0x400000。
C2 0x87e8b8 的 TSV 命中恰 28 条，全部 b9b8e88700 mov ecx；裸字节 b9b8e88700 在 EXE 恰 28 次且落在 .text。
C3 28 处按 E8/E9  rel32 后继聚类：0x42d170 14 次、0x42c1c0 4 次、0x42c900 2 次、0x42ac00 2 次、0x42a6d0 1 次、jmp 0x42a900 1 次、其余无直接调用。独立重算，不照抄卡面。
C4 0x42d170 与 0x42c1c0 函数体内是否存在 ff /8? 间接虚调用；若有列出调用点与前置 ecx 装载；若无明确记静态未见。
C5 0x685120 唯一直接调用者 0x67e685；0x67e685 字节 e8966a0000 rel32 回算 0x685120；0x67e678 ff5110 是 [ecx+0x10] 虚调用，capstone 单点精解一致。
C6 0x685542 xor eax,eax、0x68554f mov [0x87f8d4],eax，随后相邻 dword 清零写的地址与条数（独立复算），0x87f8d4 在零填充区无 raw 字节。
C7 eax 源链：0x67e685 前 eax 来自 mov eax,[esp+imm]（caller-provided 栈参数），静态是否可收敛；若卡 B 声称收敛到具体对象，独立验证否则 REFUTED。
C8 所有正反控：0x40afa0/0x40afa5/0x5671a5、0x68554f/0x685542、负控 0x87e8bd/0x87f8d5 零命中、ret c3 非 call，逐条独立 PASS/FAIL。
C9 两卡是否越界：未启动 gamemd.exe、未做动态采样、未整段 detail 反汇编、产物只写在各自目录。

## 输出
写 _r293/r293ae/audit/report.txt 与 report.json，每条 C1..C9 给判定与实测数字；最后一行 DONE。
