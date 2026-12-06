## ACE · R17 第 442 轮（2026-12-06）· 0xB78B90/0xB78B88 成对状态槽读取侧 H1 与 0xB782C4 标量槽 H2
- 2462 S442-R442-A HY4-free 请80/实17轮：有界函数 0x7D02B0..ret 0x7D038E 同时读两全局槽并在 0x7D02D9/0x7D02FA/0x7D030B 汇入同一算术链，判成对状态镜像 H1；主会话纠正卡面 0xB78B8C 虚构前提（真实 4 处）与 0x7CFE00 OTHER→READ88，重算桶 20/1/7/1/0。
- 2463 S442-R442-B HY4-free 请80/实11轮：0xB782C4 字面 3 处，0x7C9442 体 [esp+4] 仅标量哨兵检查与 cdecl 重推、无解引用，两 cmp 窗口最近 ret 前无解引用，判标量槽 H2 非指针。
- 主会话 _r442/verify_cards.py 49/49 PASS；四件套 wx 备份+sha/CR 断言；C16 floor730 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
