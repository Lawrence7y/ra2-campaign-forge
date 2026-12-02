# R291J 静态本体取证卡

轮次：R291J（第291轮第四次静态本体推进）
工作目录：/home/t628/projects/ra2-campaign-forge
产物目录：_r291/r291j/
数据基准：ra2bench/gamemd.exe，sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000，insn.tsv 在 _r281_lead/insn.tsv，symbols.json 在 out/reverse/symbols.json。

全局纪律：
1. 一次取证纪律：用一条 Bash 命令一次输出全部证据（反汇编/字节/符号/sha256/行数/正反控），禁止拆成逐条单点命令。
2. 禁止反引号出现在任何输出文件与卡片正文（此卡本身就无反引号）。
3. 禁止对整段 .text 开 capstone detail=True 全量 disasm；用 disasm_lite 或 <=64KB 分块，仅目标地址单独 detail=True。
4. 所有脚本必须带正反控自测，数字先实测再填，禁止预估；后台命令带 timeout，收口确认无孤儿进程。
5. 交付：脚本 + 文本结果写入产物目录，最后一行输出 SUMMARY 行数与 PASS/FAIL。

任务号：1143
角色：exec（hy4flash-free，申请 80 轮）

问题：Megawealth 虚表 0x7ee5f4 的三处安装点 0x5c9408、0x5c9420、0x5c9443 中，0x5c9420 与 0x5c9443 各属哪个函数？它们与构造 0x5c93e0、共享基类 0x5d5b60、析构代理 0x5d5d20 的空间与控制流关系为何？

代答判据（本卡要独立验证或推翻）：
H1：0x5c9440 是 Megawealth 虚 slot0 的标量虚析构（ret 4，内部 call 0x5d5d20 与 delete 标志判断）；0x5c9420 是同类的删除析构代理（虚表写 + jmp 0x5d5d20），0x5c93e0 是配对构造；三者构成 Megawealth 的构造/析构三件套。
H0：0x5c9420 与 0x5c9443 属其他无关函数，与 0x5c93e0 无配对关系。

必须产出（一条命令一次完成）：
1. insn.tsv 中 0x5c93c0..0x5c9500 的完整反汇编窗口（含原始字节）。
2. 0x5c9420 起点按 prologue 与 ret/jmp/int3 对齐反推的最近函数边界；0x5c9443 起点同法反推（注意 0x5c9440 是 push esi 的函数入口）。
3. 0x5c9420 与 0x5c9440 的静态直接 call 计数（操作数文本、E8 相对解码、全 PE dword 扫描三路），以及 0x5d5d20 全部 13 条 jmp/call 引用列表。
4. 0x5c9440 函数体与 0x5d5d20 入口前 32 字节的 PE 原始字节 hex dump。
5. 正反控：错位的 0x5c9421/0x5c9441 引用计数；0x5d5d20 错位数 0x5d5d21/0x5d5d1f 的引用计数；slot0=0x5c9440 与 JSON vfuncs[0] 一致性。
6. 结论：H1/H0/UNDETERMINED 三选一，逐条写清哪些是直接字节证据、哪些是静态推断；禁止把静态推断写成运行时事实。

交付文件：_r291/r291j/cardA.py、_r291/r291j/cardA.txt。文本末尾输出 SUMMARY 与 PASS/FAIL。
