## ACA · R17 第 438 轮（2026-12-06）· 0x7C93E8 下游四释放子调用 H2 与 0x7E127C 只读指针槽 H1
- 任务2450（Card A，HY4-free 请80/实际13轮3.33min无OVERTIME）：4 个下游 E8 目标 0x7CD9F5/0x7CF7BD/0x7CF7E8/0x7CDA56，紧邻实参 push 9、push esi、push esi+push eax、push 9；esi 仅入口写+出口 pop 无中间改写；3/4 call 实参非 esi 派生判 H2 混合释放；E8 命中 55/3/3/71=132。
- 任务2451（Card B，HY4-free 请80/实际5轮1.9min无OVERTIME；卡内自报3轮）：0x7E127C 实落 .rdata 只读段，静态 dword=0x00410C64 指向 .text，相邻 17 dword 常量表；限定编码 6 条 xref（读取1/call4/jmp1，写0），偏 H1 只读函数指针槽，H3（mod01/10 或寄存器中转未覆盖）不能排除。
- 主会话规则 D 复算 31/31 PASS；五项 CR OK(1081/137/337/0/2952)，C16 floor726=2580 重钉，门禁 exit=0；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
