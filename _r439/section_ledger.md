## §1774（2026-12-06 · R439）
- 0x7CD9F5 单参数 cdecl 约定 H1：入口帧指针取 [ebp+8]，首个 ret 0x7CDA55 为 C3 无 imm，函数体 97B/37 指令，下一字节 0x55 是新函数序言；ecx/ret imm/调用者栈槽回写三判据均未出现。内部调用 0x7C9430/0x7CD9F5/0x7C93E8 等保留为事实，不推定符号名或纯释放语义。
- 0x7E127C 只读槽的读取点 0x7CF6F7 实测编码 8B 2D（非 A1），ebp 在边界内两处 call ebp（0x7CF733/0x7CF751）支持 H1 函数指针解释；0x7CF761 ret 后的 [ebp+8]/[ebp+0xc] 归下一函数 0x7CF7E8。全文件 E8(0x7CD9F5)=55、FF D5=616、FF E5=16 为原始字节口径。
- 任务2453/2454 均为 HY4-free 请80/实际12与4轮、无 OVERTIME；主会话规则 D 复算 25/25 PASS；未改 EXE/FACT_INDEX，未启动 gamemd.exe，未做整段 detail。
