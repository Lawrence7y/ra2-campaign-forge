## R441 · 2026-12-06 · 0x7CF7E8 调用方双参装配尾部写回 H1 与 0x7C9442 多参 cdecl H2
- 2459 Card A（HY4-free 请80/实15轮2.22min）：0x7C93E9 mov esi,[esp+8]、0x7C93F9 call 0x7CF7BD→eax；0x7C9404 push esi、0x7C9405 push eax、0x7C9406 e8dd630000→0x7CF7E8；[ebp+8] 九处重读、0x7CFB03 a3908bb700 与 0x7CFB08 8935888bb700 写全局，首 ret 0x7CFB12 c3，判持久对象写回 H1；E8 命中 3、伪目标 0。卡面 0x7CB12 未映射、尾窗起点非边界误解码经主会话纠正。
- 2460 Card B（HY4-free 请80/实17轮1.72min）：0x7C9442 体 44B/16 指令，读 [esp+4]/[esp+8]、pop ecx 清栈、首 ret 0x7C946D c3、ret 前无内存写，判多参 cdecl H2 非 thiscall；E8 命中 2；0xB782C4 字面 3 处全读。
- 主会话 _r441/verify_cards.py 50/50 PASS；看板开工归档 R388/R389 两段至 252 行再追加；四件套 wx 备份+sha/CR 断言；C16 floor729 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
