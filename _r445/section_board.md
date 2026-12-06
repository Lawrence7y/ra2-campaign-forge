## R445 · 2026-12-06 · 0x7CF7E8 上游赋值 H2 与状态槽写入完备性 H1
- 2471 Card A（HY4-free 请80/实17轮3.55min）：0x7C93E0 xref=0、0x7C93E8 xref=172；esi 来自 0x7C93E9 mov esi,[esp+8]，eax 来自 0x7C93F9 call 0x7CF7BD 但写回前 0x7CFB00 重载 [ebp+8]；无唯一对象构造链，判 H2 异源/布局等价，H3 身份不升格。
- 2472 Card B（HY4-free 请80/实39轮3.67min）：字面 90=21/88=8/8C=4/虚构8E=0；0xB78B90 四处写者含 0x7CF79C/0x7CFE08/0x7D0387 三处 and 清零，0xB78B88 唯一写 0x7CFB08；FF15/FF25/LEA_ABS 零命中，判状态槽 H1 补强。
- 主会话 _r445/verify_final.txt 30/30 PASS；看板 247 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor733 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
