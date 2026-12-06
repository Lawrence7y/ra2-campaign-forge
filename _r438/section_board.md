## R438 · 2026-12-06 · 0x7C93E8 下游四释放子调用 H2 与 0x7E127C 只读指针槽 H1
- 2450 Card A（HY4-free 请80/实13轮3.33min）：4 下游 E8 目标 0x7CD9F5/0x7CF7BD/0x7CF7E8/0x7CDA56，紧邻实参 push 9、push esi、push esi+eax、push 9；esi 无中间改写；3/4 非 esi 派生判 H2；E8 命中 55/3/3/71=132。
- 2451 Card B（HY4-free 请80/实5轮1.9min；卡内自报3轮）：0x7E127C 实落 .rdata 只读，静态 dword=0x00410C64 指向 .text，相邻 17 dword 常量表；6 条 xref（读1/call4/jmp1，写0），偏 H1，H3 未排除。
- 主会话复算 31/31 PASS；四件套 wx 备份+sha/CR 断言写入；C16 floor726=2580 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
