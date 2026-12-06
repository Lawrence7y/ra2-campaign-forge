## R442 · 2026-12-06 · 0xB78B90/0xB78B88 成对状态槽读取侧 H1 与 0xB782C4 标量槽 H2
- 2462 Card A（HY4-free 请80/实17轮2.90min）：函数 0x7D02B0..ret 0x7D038E 同时读 0x7D02BE a1908bb700 与 0x7D02CB 8b0d888bb700，在 0x7D02D9 03480c/0x7D02FA 095008/0x7D030B 83a488c400000000 汇入同一算术链，判成对状态镜像 H1；字面 90=21/88=8，主会话重算桶 20/1/7/1/0，纠正卡面 0xB78B8C 虚构前提与 0x7CFE00 OTHER→READ88。
- 2463 Card B（HY4-free 请80/实11轮2.27min）：0xB782C4 字面 3 处，0x7C9442 体 [esp+4] 仅 cmp -0x20 哨兵与 cdecl 重推、无 LEA/解引用，两 cmp 窗口最近 ret 前无解引用，0x7D342A [eax+0xc] 在 ret 0x7D33FC 之后排除，判标量槽 H2。
- 主会话 _r442/verify_cards.py 49/49 PASS；看板 256 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor730 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
