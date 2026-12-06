## R450（2026-12-06）三调用点第二实参 H2 异源与 C11 阻断假阳性纠偏
- 任务2486（HY4-free 请80/实12轮）判 0x7CF7E8 三调用点第二实参 H2 异源：无共同构造函数（三处 lea ecx,[esp+X]=0），S1 push eax，S2/S3 push [ebp+0xc] 同槽写 @0x7D0F8E；同叶子 0x7CF7BD 返回仅为值等价。
- 任务2487（HY4-free 请80/实31轮）判 0xB78B90/88 双槽 H2：29 条字面引用分属四区间，第三方区间无到 0x7CF7E8/0x7D02BE 的直接 E8 边；寄存器/间接引用不可判。
- 任务2488（HY4-free 请80/实37轮只读）C16 现态 H1；其 C11 阻断 H2 经主会话复算为假阳性，四例 R065 窗口内自述行 verify_recheck_line=True。verify_final.py 28/28 PASS；看板归档 R396/R397 两段；五项 CR OK；未改 EXE/FACT_INDEX/门禁、未启动 gamemd.exe、无孤儿。

