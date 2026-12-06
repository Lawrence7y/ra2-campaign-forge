## ACJ · R17 第 447 轮（2026-12-06）· 0x7CF7BD 叶子多源 H2 与 0x7CD9F5/0x7CDA56 独立关系 H2
- 2477 S447-R447-A HY4-free 请80/实49轮3.95min无OVERTIME：叶子 0x7CF7BD 体 43B/14 指令，[0xB78B94]/[0xB78B98] 两次装载经两条 lea 合成同一边界表达式；第二实参 0x7C9406 push esi ← [esp+8]，0x7D0FD8/0x7D101C push ebx ← [ebp+8]，判 H2 异源，运行期身份不升格。
- 2478 S447-R447-B HY4-free 请80/实18轮2.05min无OVERTIME：0x7CD9F5 97B 分配器 E8→0x7C9430 返回写数组项不写全局槽；0x7CDA56 21B 无 E8/无全局读写，xref 55/71，判 H2 独立函数，非同对象分配释放对。
- 主会话 _r447/verify_final.txt 复算 69/69 PASS（含主会话纠偏：两次装载为复合边界源，非互斥 EAX 源）；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿取证进程。
