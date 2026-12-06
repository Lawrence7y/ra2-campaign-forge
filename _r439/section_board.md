## R439 · 2026-12-06 · 0x7CD9F5 cdecl H1 与 0x7E127C 读取槽 ebp 双调用 H1
- 2453 Card A（HY4-free 请80/实12轮2.93min）：0x7CD9F5 97B/37 指令，首 ret 0x7CDA55 C3，入口 [ebp+8] 单参；H2 三判据排除；E8 指向该函数 55 处。
- 2454 Card B（HY4-free 请80/实4轮2.45min）：0x7CF6F7 实测 8B 2D（纠 A1 卡面偏差）；边界内 ebp 两处 FF D5 call（0x7CF733/0x7CF751），0x7CF75F pop ebp、首 ret 0x7CF761；FF D5=616/FF E5=16。
- 主会话 _r439/verify_cards.py 25/25 PASS；四件套 wx 备份+sha/CR 断言；C16 floor727 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
