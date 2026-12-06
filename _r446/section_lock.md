## ACI · R17 第 446 轮（2026-12-06）· 0x7CF7E8 三调用点同源叶子返回与 C11 现态复核
- 2474 S446-R446-A HY4-free 请80/实31轮：0x7CF7E8 直接 E8 xref 恰 0x7C9406/0x7D0FD8/0x7D101C，三处 ebp8 实参同源于叶子 0x7CF7BD 返回（0x7C9405 push eax、0x7D0F8E mov [ebp+0xc],eax 后两路 push [ebp+0xc]）；H1 字节级单一静态来源，运行期身份不升格。
- 2475 S446-R446-B HY4-free 请80，wait 报 1 轮/12.22min 带 [OVERTIME] 后台探索超时：R434 C11 十二 id 现态仍 12/12 可修缺行，三表 sha 前16一致；C9 描述过期而非判据失效，C11b gap=12 正控、9999 反控通过。
- 主会话 _r446/verify_final.txt 61/61 PASS；四件套 wx 备份+sha/CR 断言；C16 floor733=1360 sha41b8d1e2 本轮实测已钉无需改门禁；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿取证进程。
- C16 补记：§2.733 少 1 B 已按 wx 备份补 1 个 ASCII 句点恢复，C16_FLOORS/sha 未改，最终门禁 exit=0。
