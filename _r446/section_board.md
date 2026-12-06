## R446 · 2026-12-06 · 0x7CF7E8 三调用点同源叶子返回与 C11 现态复核
- 2474 Card A（HY4-free 请80/实31轮2.53min）：0x7CF7E8 直接调用 0x7C9406/0x7D0FD8/0x7D101C；三处 ebp8 实参同源于 0x7CF7BD E8 返回值，0x7CF7F1/0x7CF7F6/0x7CF7FB 字段读取佐证；H1 静态来源同一，运行期身份留 win-main。
- 2475 Card B（HY4-free 请80，wait 报 1 轮/12.22min 带 [OVERTIME] 后台探索超时）：R434 C11 十二 id 仍 12/12 可修缺行，三表 sha 前16一致；C9 描述过期而判据更强，C11b gap=12、9999 反控通过。
- 主会话 _r446/verify_final.txt 61/61 PASS；看板本轮 256 行<=300 未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor733=1360 sha41b8d1e2 已钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
- C16 补记：§2.733 C16 口径 1359/1360 B，本轮补 1 B 恢复；未改门禁常量，最终 check_disc.py exit=0。
