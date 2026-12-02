# 卡 R293AJ-AUDIT · 跨家族只读审计（audit，不执行写入）

## 角色
审计员（audit）。只读复核，不得修改 _r293/ 下任何既有文件，不得写仓库文件；允许在 /tmp 写临时脚本并用后删除。用一条 python3 here-doc 一次性复算全部结论，禁止逐条命令磨轮次。申请 50 轮。必须一次到位给出 C1..C11 全部判定，不要逐条分命令。

## 复核对象
- _r293/r293aj/cardA/report.txt 与 summary.json（任务 1272）
- _r293/r293aj/cardB/report.txt 与 summary.json（任务 1273）
权威输入：ra2bench/gamemd.exe、_r281_lead/insn.tsv。主会话独立复算要点：EXE sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，TSV sha 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，TSV 1392706 行。所有结论必须由原始数据复算，不得照抄卡面。

## 复核项（每条给 CONFIRMED / REFUTED / PARTIAL 及实测数字）
C1 两卡是否越界：未启动 EXE、未动态采样、未整段 detail 反汇编、只写各自目录、无孤儿进程声明；summary.json 与 report.txt 是否都 DONE。
C2 输入与段表：独立复算两个 SHA256、TSV 行数、ImageBase、.text/.rdata/.data 的 VA/raw/size，确认 0x7e195c 落 .rdata raw 0x3e195c。
C3 32 项表：独立从 raw 0x3e195c 读 128 字节解 32 dword，核对 slot18..31 目标为 0x6d0a20/0x4f45b0/0x5bda80/0x5bdc80/0x5bdaa0/0x5bdab0/0x565aa0/0x565b00/0x565bc0/0x577920/0x693060/0x56bbe0/0x653f50/0x654490；slot1 为 0x7fab38。
C4 直接 E8/E9 引用：独立一次流式扫 TSV，对 e8/e9 裸字节做 rel32 回算，核对 14 目标直接引用计数为 0x5bda80=12、0x5bdc80=11、0x654490=8、0x565b00=3、0x5bdaa0=2、0x577920=2、0x653f50=2、0x56bbe0=1，其余 6 目标 0，合计 41，E9 应为 0。
C5 ecx 分布：对 C4 的 41 个直接 caller，各取 call 前最多 10 条 TSV 指令，判定最近 ecx 定义；核对是否全部为 b9e8f78700 即 mov ecx,0x87f7e8（imm=41，caller-provided=0），检查卡A 是否用 6 条窗口导致少数漏检。
C6 零直接引用解释：6 个零引用目标（0x6d0a20/0x4f45b0/0x5bdab0/0x565aa0/0x565bc0/0x693060）是否被卡A只作为虚调用候选且未强行定名；检查是否把 disp 当表索引做了无证据推断。
C7 imm32 八处写：独立扫 TSV 指令边界裸字节中 5c197e00 与 64197e00，核对各 4 处及 8 条 dest（0x40d1b2/0x40d1bc/0x40d295/0x40d29b/0x5bda4a/0x5bda68/0x5be0ad/0x5be0b4），核对三组写地址差 6/0x1e/7；剔除 0x40d1bf 类 imm32 中间字节伪命中。
C8 this 来源与写间区域：独立复算 0x40d290/0x5bda40/0x5bdf70 三个函数入口，核对 this 来自入口 ecx（分别存 ebx/esi/ebp），两组写严格之间 call/ret/其它 this 字段读写均为 0，严格之间指令数 0/4/0；确认 0x5bda43 的 call 0x692290 位于第一写之前而非两写之间。
C9 直接 caller 与基线：独立扫 E8 rel32 核对 0x40d290/0x5bda40/0x5bdf70 直接 caller 数 0/1/1，后两者调用者 0x40d195/0x67e870 且最近 ecx 写者均为 0x87f7e8；0x42d170 的直接 caller 数 18 且用 10 条窗口核查全部为 ecx=0x87e8b8（含 0x587e84/0x587f0a/0x587f7a/0x587ff2 需要 10 条窗口）。核对 0x87f7e8 与 0x87e8b8 确为不同 imm。
C10 0x5518 引用与字段辨析：独立复算 [reg+0x5518] 操作数引用 8 处，3 写 0x7e195c、3 写 0x7e1fbc/0x7edfac/0x7f108c、2 lea；divmod(0x5518,0x84)=(0xa5,0x4)，0x5518 与 0x42d204 的 0x84 非同一字段；检查两卡是否臆造字段名或把 0x7e195c 说成 RTTI。
C11 正反控与文本质量：核对卡A 9/9 正+4/4 负、卡B 12/12 正+5/5 负是否可由原始数据复算；检查 cardA/cardB report.txt 的 POSITIVE 段是否残留 FAIL 字样、summary.json 是否缺 DONE/final_line 键；检查负控 884d01 字节子串巧合是否标注清楚。发现文字瑕疵不否定核心结论，但必须逐条指出。

## 输出
写 _r293/r293aj/audit/report.txt 与 report.json，每条 C1..C11 给判定与实测数字，最后一行 DONE。禁止预估数字，禁止照抄卡面；所有结论由原始数据复算。
