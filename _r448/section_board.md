## R448 · 2026-12-06 · .rdata 间接槽 H1 与 C11/C16 现态 H1
- 2480 Card A（HY4-free 请80/实3轮）：三个 .rdata 槽值落 .text，全量 72 引用/61 FF15 间接调用（主会话复算纠偏列举上限），判 H1；B78B 两槽零写者判 H2。
- 2481 Card B（HY4-free 请80/实12轮）：门禁 R166 FAIL=0，C11 十二 id gap=12、9999 反控通过，R137 五 FAIL 过期，C16_FLOORS sha41b8d1e2 未改。
- 主会话 _r448/verify_final.txt 复算 53/53 PASS；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
