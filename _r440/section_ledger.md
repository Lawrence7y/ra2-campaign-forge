## §1775（2026-12-06 · R440）
- 0x7C9430 cdecl 单参分配器 H1：调用点 0x7CDA0E push 0x18、0x7CDA10 e8 1b ba ff ff（rel32 -17893→0x7C9430）、0x7CDA17 pop ecx；目标入口 ff35c482b700ff742408e80300000059，push [0xB782C4] 后读 [esp+8]（入口 +4）为唯一栈参，首 ret 0x7C9441 c3，体 0x12B/6 指令，无 [ebp+X]/ecx this。全文件 E8→0x7C9430 54 处、伪目标 0 处。
- 0x7CF7BD 纯叶子 H1（入口 a1948bb7008d0c80a1988bb7008d0c88，首 ret 0x7CF7E7 c3，体 43B/14 指令，内存写 0）；0x7CF7E8 状态更新 H2（入口 558bec83ec148b550c8b4d0853568b41，扩展首 ret 0x7CFB12；0x180 窗口内读 52/写 28/RMW 94，0x7CF85F/0x7CF863/0x7CF881/0x7CF94D 四处 RMW 字节实测；由 0x7C93F9/0x7C9406 两处 E8 直接调用）。
- 任务2456/2457 均 HY4-free 请80/实23与25轮、无 OVERTIME；主会话规则 D 复算 41/41 PASS；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未做整段 detail。
