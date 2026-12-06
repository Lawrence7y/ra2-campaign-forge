## ABZ · R17 第 437 轮（2026-12-06）· 0x7C8B3D 调用约定 H1 与 0x7C93E8 单参数释放体 H1
- 任务2447（Card A，HY4-free 请80/实际7轮2.18min无OVERTIME）：4499 个 E8 目标点；10 个样本 push 紧邻 9/10、栈恢复 10/10、不确定 0/10，唯一无 push 样本 0x4E0D6B 仍有 add esp,4/ret 4；H1 cdecl 参数约定。
- 任务2448（Card B，HY4-free 请80/实际8轮2.48min无OVERTIME；卡内自报5轮）：0x7C93E8 入口 568b742408，到 ret 0x7C9416 共 47 字节，[esp+X]={0x8}，esi 唯一读 [esp+8]，4 个 E8 调用，出口 C3；tail 中 je 目标 NULL 出口也为 ret，H1 单参数释放体。
- 主会话规则 D 复算 17/17 PASS（首版两期望写错已按实测改正）；五项 CR OK，C16 floor725 重钉，门禁 exit=0；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

