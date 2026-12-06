## 2.725（2026-12-06 R437）0x7C8B3D thunk 调用方 cdecl 约定与 0x7C93E8 单参数释放体
- 任务2447（Card A，HY4-free 请80/实际7轮2.18min无OVERTIME）全文件 E8 字节搜索得 4499 个目标为 0x7C8B3D 的静态调用点，零整段 detail。按卡内 10 个有限样本（0x43AE5D/0x6D028B/0x47ADDF/0x47AADF 加 6 个均匀点）逐窗复算：9/10 样本 E8 前 0x20 对齐窗口内有 push 且 9/10 在 12 字节内紧邻，10/10 E8 后 0x10 有 add esp,4/pop ecx/ret 4 栈恢复，0/10 跨入 push ebp 函数序；唯一无 push 样本 0x4E0D6B 仍有 add esp,4 与 ret 4。判 H1 cdecl 参数约定；样本窗口不能证明全部 4499 点同构。
- 任务2448（Card B，HY4-free 请80/实际8轮2.48min无OVERTIME；卡内自报5轮，以 harness num_turns=8 为准）核 0x7C93E8 释放体：入口 568b742408，首条 ret 0x7C9416、长度 0x2F/47 字节，函数体 [esp+X] 偏移集合仅 {0x8}，esi 唯一定义来自 mov esi,[esp+8]，4 个 E8 调用目标 0x7CD9F5/0x7CF7BD/0x7CF7E8/0x7CDA56，函数体内间接调用 0，出口 C3 无 imm。两 je 目标 0x7C942E/0x7C9417 在首条 ret 之后，tail 中 0x7C942E 为 pop esi/ret，NULL 出口仍 C3；判 H1 单参数 cdecl 释放函数，与 thunk 11 字节 ff742404 e8a2080000 59 c3 的 push-call-pop-ret 链一致。
- 主会话规则 D 独立复算：首版 40 项 38 PASS/2 FAIL 均为主会话期望写错（均匀点与卡内样本选择口径不同、证据文件轮次占位未回填），按证据复算后 17/17 PASS，未发现证据反例；同步回填两张证据文件实际轮次 7/8 与 OVERTIME=0。
- 边界：未改 EXE/FACT_INDEX，未启动 gamemd.exe，未整段 detail；运行期参数值、间接调用 [0x7E127C] 的目标与 NULL 分支是否触发留 win-main 动态卡建议。

