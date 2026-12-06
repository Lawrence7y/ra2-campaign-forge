## R447 · 2026-12-06 · 0x7CF7BD 叶子多源 H2 与 0x7CD9F5/0x7CDA56 独立关系 H2
- 2477 Card A（HY4-free 请80/实49轮3.95min）：0x7CF7BD 叶子 43B/14 指令，两全局装载合成复合边界表达式；三处 0x7CF7E8 调用第二实参载体 esi/ebx 不同源，判 H2，运行期身份不升格。
- 2478 Card B（HY4-free 请80/实18轮2.05min）：0x7CD9F5 97B 分配器返回只写数组项，0x7CDA56 21B 无 E8/无全局读写，xref 55/71，判 H2 独立函数，非分配释放对。
- 主会话 _r447/verify_final.txt 69/69 PASS；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
