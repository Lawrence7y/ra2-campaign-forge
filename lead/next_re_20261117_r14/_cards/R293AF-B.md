# 卡 R293AF-B · 静态本体：0x583180 返回对象与 0x87e8b8 零初始化独立证据

## 角色
执行员（exec），只读静态取证。不得启动 gamemd.exe、不得做动态采样、不得整段 detail 反汇编。所有产物只写 _r293/r293af/cardB/。用一次性 python3 here-doc 完成检索+统计+校验+正反控，禁止逐条单点命令磨轮次。请申请 80 轮。

## 输入
- EXE: ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表: _r281_lead/insn.tsv（1392706 行，字段 地址 TAB 裸字节 TAB 助记 TAB 操作数）。
- 上一轮证据: _r293/r293ae/EVIDENCE_R293AE.md。

## 待答问题与区分观察
问题：0x42c1c0 入口 lea esi,[ecx+0x4c] 的 caller-provided ecx 在 4 处调用点是否均为静态常量 0x87e8b8，且该对象在静态镜像中是否有初始化写链？
区分观察：若 4 处 mov ecx,0x87e8b8 是唯一 ecx 装载且无 [0x87e8b8] 静态写链，则对象初始状态静态不可判；若发现 mov [0x87e8b8] 写链，则记录具体地址和值。同时验证 0x583180 在 EXE 中是否只有一个函数体、其返回 eax 在 0x42d1ce/0x42d1e9 处如何被解引用。

## 任务（一次命令产出全部）
1. 复算 SHA256 与 TSV 行数；统计 0x87e8b8 在 TSV 中作为操作数的全部引用（预期 28 条 mov ecx,imm），逐条列出地址与裸字节；特别标注 4 处 0x42c1c0 caller（0x56721a/0x581f77/0x584d86/0x584e2b）与 2 处 0x42ac00 caller。
2. 搜索 TSV 中所有对 0x87e8b8 的内存写（格式 mov dword ptr [0x87e8b8], imm 或类似）；若无，明确记静态未见写链。检查裸字节 imm32 b8e88700 在 EXE 中出现的全部偏移并统计落在 .text/.data 的数量（只需出现次数，不逐字节解析）。
3. 完整转出 0x583180 函数体到其 ret（用 TSV 区间，不整段 detail），列出所有 ret 地址、所有 mov eax,... 与 call 指令；确认 0x42d1e9 的 mov ecx,[eax] 是否读返回对象首 dword（只记字节，不推断类型）。
4. 转出 0x42c1c0 从入口到 ret 的完整指令区间，统计对 [esi]、[esi+0xc]、[esi-0xc] 的全部读写与直接 call 目标；明确无 ff /2 间接调用。
5. 独立复核：0x87f810 在 TSV 的全部引用（已知 2 处），及 0x42a624 入口 32 条指令；与卡 A 互为交叉验证但不要照抄卡 A（此时卡 A 可能尚未产出）。
6. 正反控：正控至少 6 条（0x56721a=b9b8e88700、0x56721f=E8→0x42c1c0 的 rel32 回算、0x42c1c8=8d714c、0x42c1fe=c70000000000、0x583180 入口 8a44240c、0x42a624=b810f88700）；负控至少 3 条（0x87e8b9 操作数零命中、0x42d18f 非 ff500c 起始、0x87f811 操作数零命中）。
7. 写出 _r293/r293af/cardB/report.txt 与 summary.json，逐任务给数字与 PASS/FAIL，最后一行 DONE。所有数字实测，禁止预估。

## 纪律
只读，不改仓库文件。不启动 EXE。不做整段 detail。无孤儿进程。
