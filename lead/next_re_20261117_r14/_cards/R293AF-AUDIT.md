# 卡 R293AF-AUDIT · 跨家族只读审计（audit，不执行写入）

## 角色
审计员（audit）。只读复核，不得修改 _r293/ 下任何既有文件、不得写仓库文件；允许在 /tmp 写临时脚本并用后删除。用一条 python3 here-doc 一次性复算全部结论，禁止逐条命令磨轮次。请申请 50 轮。

## 复核对象
两张执行卡产物（执行完成后才可读）：
- _r293/r293af/cardA/report.txt 与 summary.json（任务 1256）
- _r293/r293af/cardB/report.txt 与 summary.json（任务 1257）
权威输入：gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）、_r281_lead/insn.tsv（sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000）。

## 复核项（每条给 CONFIRMED / REFUTED / PARTIAL 及实测数字）
C1 两卡是否越界：未启动 EXE、未动态采样、未整段 detail 反汇编、只写各自目录、无孤儿进程声明。
C2 0x42d170 入口至 0x42d204 的指令区间：复算 0x42d175=8bd9、0x42d182=8d7374、0x42d18a=8b06、0x42d18c=8bce、0x42d18e=ff500c、0x42d200=8b17、0x42d202=8bcf、0x42d204=ff9284000000；确认 esi 源自 [ebx+0x74] 且 ebx=ecx，edi 源自 [esp+0x24]，edx=[edi]。
C3 0x583180 内 0x42d1ce/0x42d1e9 的 mov ecx,[eax] 是否紧随 call 0x583180；查 0x583180 的所有 ret 点是否均经 eax=ecx 或等价输出，独立复核返回对象首 dword 的说法是否有字节支撑，若卡 A/B 声称更强结论则 REFUTED。
C4 0x87f810 引用恰 2 处（0x42a624=b810f88700、0x42c1c3=bf10f88700）；0x42a624/0x42c1c0 均构造 [ecx+0x4c] 与 3 元素步长 0x18 的静态数据模式，独立复算 0x42a62d=8d694c、0x42a634=c744241003000000、0x42c1c8=8d714c、0x42c1cd=bb03000000、0x42c1e2=8b0437、0x42c1f1=8b0c37。
C5 0x87e8b8 引用恰 28 条全部 mov ecx,imm；4 处 0x42c1c0 caller 地址 0x56721a/0x581f77/0x584d86/0x584e2b 后随 E8→0x42c1c0，rel32 回算正确；无 mov [0x87e8b8],imm 写链。
C6 裸字节 imm32 b8e88700 与 b810f88700 在 EXE 出现次数是否分别 >=28 与 >=2；落在 .text 的前提是否成立（用 pefile 段表判定）。
C7 正反控逐条独立 PASS/FAIL：至少覆盖 0x42d175/0x42d182/0x42d18e/0x42c1c8/0x42c1fe/0x42a624/0x583180 入口，负控 0x42d18f、0x87e8b9、0x87f811、0x42d205、0x40af26=ret c3。
C8 两卡 summary.json 的 PASS/FAIL 计数与 report.txt 中逐条结论是否一致；若某条卡面声称数字与实测不符，列出具体差异与正确数据。

## 输出
写 _r293/r293af/audit/report.txt 与 report.json，每条 C1..C8 给判定与实测数字，最后一行 DONE。禁止预估数字，禁止照抄卡面。
