# R291K 静态本体取证卡 B

轮次：R291K（第291轮第五次静态本体推进）
工作目录：/home/t628/projects/ra2-campaign-forge
产物目录：_r291/r291k/
数据基准：ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000；_r281_lead/insn.tsv；out/reverse/symbols.json。

全局纪律：
1. 一次取证纪律：用一条 Bash 命令调用脚本，一次输出全部证据（PE 原始 dword 扫描、insn.tsv 操作数与 E8/E9 rel32 解码、JSON 全类 vfuncs、sha256、行数、正反控），禁止拆成逐条单点命令。
2. 卡片及输出文件禁止出现反引号字符。脚本用 python3 + pefile + insn.tsv；不得对整段 .text 开 capstone detail=True；后台命令带 timeout。
3. 所有数字先实测再填，禁止预估；脚本末尾输出 SUMMARY 与 PASS/FAIL 自测行。
4. 交付：_r291/r291k/cardB.py 与 _r291/r291k/cardB.txt。

任务号：1148
角色：exec（provider magpie-anthropic，model work/cn:hy4flash-free，申请 80 轮）

问题：R291J 把 0x5c9420 定性为无 prologue 的 dtor 形 stub（mov [ecx],0x7ee5f4; jmp 0x5d5d20），但同时声明其 deleting thunk 语义属静态推断。那么在本机静态可判范围内，0x5c9420 究竟可经哪些具体路径到达？它是否在 symbols.json 任一类的 vfuncs 中，或作为 rel32 call/jmp 目标出现，或以 dword 常量出现在 PE 中？

代答判据：
H1（静态不可达）：0x5c9420 不在 988 个类中任一 vfuncs 内，insn.tsv 中 E8/E9 rel32 解码直接指向 0x5c9420 的计数为 0，操作数文本引用计数为 0，PE 全文件 dword 0x005c9420 出现次数为 0；而对照 0x5c9440 是 Megawealth vfuncs[0] 且 PE dword 至少出现 1 次，0x5d5d20 有 13 条 rel32 引用。由此只能把它定性为孤立 stub，不能声称静态可达。
H0：以上任一计数非零，存在可列的具体引用点。

必须产出（一条命令一次完成）：
1. PE 校验：sha256、节表、指令窗口 0x5c93c0..0x5c9470 完整反汇编（地址、原始字节、助记符、操作数），以及 0x5c9420 起 7 字节、0x5c9440 起 34 字节的 PE hex dump。
2. 0x5c9420 四路引用扫描并逐条列出：操作数文本命中；E8/E9 rel32 解码命中（insn.tsv 全表）；全 PE 文件 dword 0x005c9420 / 0x005c9421 / 0x005c941f 三值出现位置（文件偏移+可映射 VA）；symbols.json 全部 988 类 vfuncs 中等于 0x005C9420 的 (类名,槽号)。
3. 对照扫描：对 0x5c9440、0x5c9430、0x5d5d20 做同样四路扫描，输出计数与引用列表；验证 0x5d5d20 的 13 条 rel32（6 jmp + 7 call），验证 0x5c9440 是 Megawealth slot0。
4. 控制流局部重建：0x5c9410..0x5c9461 每条指令列出，标注最近前驱终止符、0x5c9420 的 jmp 目标 rel32 解码、0x5c9440 内部 call 0x5d5d20 的 rel32 解码、test [esp+8],1/operator delete/ret 4 的存在；禁止用定长窗口，按 ret/jmp 终止符截断。
5. 正反控：正控 sha256_match=True、insn.tsv 升序=True、0x5d5d20 的 13 条引用、0x5c9440=JSON slot0；反控错位 0x5c9421/0x5c941f 引用计数、随机类 vfunc 对照、0x5c9470 起 MultiplayerObserverTeam 函数不得归入 0x5c9440 body。
6. 结论 H1/H0/UNDETERMINED；明确「静态不可达不等于运行时不可达」，禁止把静态推断升格为运行时事实。

交付文件：_r291/r291k/cardB.py、_r291/r291k/cardB.txt。脚本必须正反控自测，文本末行输出 SUMMARY 与 PASS/FAIL 计数。
