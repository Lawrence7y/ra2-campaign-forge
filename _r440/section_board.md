## R440 · 2026-12-06 · 0x7C9430 cdecl H1 与 0x7CF7E8 下游字段 RMW H2
- 2456 Card A（HY4-free 请80/实23轮3.88min）：0x7CDA0E push 0x18→0x7C9430，入口 ff35c482b700ff742408e80300000059、唯一栈参 [esp+4]、首 ret 0x7C9441 c3、体 0x12B/6 指令、无 ecx this；H1；E8 54、伪目标 0。
- 2457 Card B（HY4-free 请80/实25轮3.03min）：0x7CF7BD 纯叶子 H1（43B/14 指令、内存写 0）；0x7CF7E8 扩展首 ret 0x7CFB12、0x180 窗口内 RMW 94 候选（0x7CF85F/0x7CF863/0x7CF881/0x7CF94D 字节实测），H2；调用方 0x7C93F9/0x7C9406。
- 主会话 _r440/verify_cards.py 41/41 PASS；四件套 wx 备份+sha/CR 断言；C16 floor728 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
