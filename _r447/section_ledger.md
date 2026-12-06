## §1782（2026-12-06 · R447）
- 0x7CF7BD 叶子返回源 H2：43B/14 指令，[0xB78B94]/[0xB78B98] 两次全局装载经两条 lea 合成同一 ecx 边界表达式（主会话复算纠偏，不描述为互斥 EAX 源）；第一 cdecl 参仅范围校验；失败出口 xor eax,eax。三处 0x7CF7E8 调用第二实参载体分别为 esi（[esp+8]）与 ebx（[ebp+8]），与叶子返回值不同源。运行期身份不升格。
- 0x7CD9F5/0x7CDA56 关系 H2：前者 97B 含唯一分配器 E8→0x7C9430，返回值写 [index*4+0x87C2A8] 不写受监视全局槽；后者 21B 无 E8、无全局读写，仅从自身入参派生同数组项经 FF15 间接调用。两函数 xref 55/71，不构成同一对象分配/释放对；动态配对留 win-main。
- 任务2477 请80/实49轮无OVERTIME；任务2478 请80/实18轮无OVERTIME；主会话 _r447/verify_final.txt 复算 69/69 PASS（31 字节锚点、6 组 E8 xref、第二实参 push 顺序、C11/C16 校验、正反控）；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail。
