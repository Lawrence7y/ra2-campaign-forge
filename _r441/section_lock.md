## ACD · R17 第 441 轮（2026-12-06）· 0x7CF7E8 双参装配尾部写回 H1 与 0x7C9442 多参 cdecl H2
- 2459 S441-R441-A HY4-free 请80/实15轮：0x7C9404/05 push esi,eax→0x7CF7E8，[ebp+8] 九处重读、0x7CFB03/0x7CFB08 写全局 0xB78B90/0xB78B88，判持久对象写回 H1；字面 0x7CB12 未映射、子代理尾窗起点非边界误解码经主会话按字节纠正。
- 2460 S441-R441-B HY4-free 请80/实17轮：0x7C9442 体 44B/16 指令、读 [esp+4]/[esp+8]、pop ecx 清栈、首 ret 0x7C946D c3、ret 前无内存写，判多参 cdecl H2 非 thiscall；0xB782C4 字面 3 处全读。
- 主会话 _r441/verify_cards.py 50/50 PASS；看板先归档 R388/R389 两段（252 行）后追加；四件套 wx 备份+sha/CR 断言；C16 floor729 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
