
## ACM · R17 第 450 轮（2026-12-06）· 三调用点第二实参 H2 异源与 C11 阻断假阳性纠偏
- 2486 S450-R450-A HY4-free 请80/实12轮5.03min无OVERTIME：E8→0x7CF7E8 恰 3 处，三处 lea ecx,[esp+X]=0，无共同构造函数；S1 push eax，S2/S3 push [ebp+0xc] 同槽写 @0x7D0F8E；判 H2 异源，同叶子返回仅为值等价。
- 2487 S450-R450-B HY4-free 请80/实31轮4.35min无OVERTIME：0xB78B90/88 共 29 字面引用分属四区间，第三方两区间无直接 E8 边到写回/读取函数；判 H2 非同一调用链，寄存器/间接引用为静态边界。
- 2488 S450-R450-C HY4-free 请80/实37轮5.98min无OVERTIME只读：C16 现态 H1（734/735/736/737=873/894/1426/1094 sha07be379e 门禁sha49a5f991）；C11 补写阻断 H2 经主会话复算否证：id22/26/27/28 用 R065 窗口内自述行均 verify_recheck_line=True。
- 主会话 _r450/verify_final.py 28/28 PASS，四件套 wx 备份+sha/CR 断言写入；看板先归档两段至 253 行再追加；未改 EXE/FACT_INDEX/DISC_RECHECK/门禁、未启动 gamemd.exe、未整段 detail、无孤儿。
