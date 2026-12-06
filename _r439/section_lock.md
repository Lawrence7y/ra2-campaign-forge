## ACB · R17 第 439 轮（2026-12-06）· 0x7CD9F5 cdecl H1 与 0x7E127C ebp 双 call H1
- 2453 S439-R439-A HY4-free 请80/实际12轮：0x7CD9F5 97B/37 指令，首 ret 0x7CDA55 C3，入口 [ebp+8] 单参，H1 调用约定、H2 三判据排除；E8 55 命中。
- 2454 S439-R439-B HY4-free 请80/实际4轮：0x7CF6F7 编码 8B 2D 纠偏 A1；边界内 ebp 两处 FF D5 call（0x7CF733/0x7CF751）支持 H1；FF D5=616/FF E5=16。
- 主会话 _r439/verify_cards.py 25/25 PASS；四件套 wx 备份+sha/CR 断言；C16 floor727 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
