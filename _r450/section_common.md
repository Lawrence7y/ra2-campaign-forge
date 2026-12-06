
## 2.738（R450 · 2026-12-06）静态三调用点第二实参来源与全局槽下游关系
- 问题：0x7CF7E8 三个 E8 调用点的第二实参能否静态追到同一类对象初始化路径（同一构造函数 ecx=[esp+X]），还是异源？区分依据是同构造函数/同栈槽/同写点三者同时成立才判 H1。
- 任务2486（S450-R450-A，HY4-free 请80/实12轮5.03min无 OVERTIME）：E8→0x7CF7E8 全 .text 恰 3 处 0x7C9406/0x7D0FD8/0x7D101C；三处 lea ecx,[esp+X]=0，共同 E8 只有叶子 0x7CF7BD；S1 为 push eax @0x7C9405，S2/S3 为 push [ebp+0xc] @0x7D0FD5/0x7D1019，同槽写 @0x7D0F8E。判 H2：不是同一构造函数初始化路径，只有叶子返回值等价；S2/S3 同函数同槽，非三者两两独立。
- 任务2487（S450-R450-B，HY4-free 请80/实31轮4.35min无 OVERTIME）：0xB78B90/0xB78B88 字面引用 29 条逐条 detail 复核；写回 0x7CFB03/08 在 [0x7CF7E8,0x7CFB12]，读取在 [0x7D02BE,0x7D038E]；第三方区间 [0x7CF79C,0x7CF7BC] 与 [0x7CFB13,0x7CFE1B] 无到两个已知函数的直接 E8 边。判 H2：双槽引用未汇入同一直接调用链；寄存器/间接引用不可判为静态边界。
- 任务2488（S450-R450-C，HY4-free 请80/实37轮5.98min无 OVERTIME；只读）：C16 现态 H1（floors 734/735/736/737=873/894/1426/1094、sha 07be379e、门禁 sha 49a5f991、rc=0/FAIL=0）；其 C11 补写路径 H2 结论经主会话复算为假阳性：verifier R4 只要求 round>establish 且 ROUND_WINDOWS 有窗口，不要求 round 来自证据路径本身。
- 主会话独立复算 _r450/verify_final.py 28/28 PASS：EXE sha、四处字节锚点、0x90 8b b7 00 真实计数21、0xDEADBEEF 反控0、C11/C16 常量、R36..R65 窗口、两卡片判据；另对 id22/26/27/28 用 R065 窗口内自述行实跑 verify_recheck_line 四例全 True，临时产物已删。未改 EXE/FACT_INDEX/DISC_RECHECK/门禁。
