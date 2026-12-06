## §1777（2026-12-06 · R442）
- 0xB78B90/0xB78B88 成对状态槽读取侧 H1：函数 0x7D02B0..ret 0x7D038E（后随 0x55）同时读 0x7D02BE a1908bb700 与 0x7D02CB 8b0d888bb700，在 0x7D02D9 03480c、0x7D02FA 095008、0x7D030B 83a488c400000000 汇入同一算术链；字面 0xB78B90 21 处、0xB78B88 8 处。主会话重算桶 READ90=20/WRITE90=1/READ88=7/WRITE88=1/OTHER=0；卡面 0xB78B8C 虚构前提错误（真实 4 处），0x7CFE00 cmp 归入 OTHER 已按读取语义纠正，H1 不变。
- 0xB782C4 标量槽 H2：字面 3 处（0x7C9432/0x7D105B/0x7D33D7），0x7C9442 体 16 指令首 ret 0x7C946D，[esp+4] 仅 cmp -0x20 哨兵与 cdecl 重推，无 LEA/解引用；两 cmp 均为 83 3d ... 00，最近 ret 前无解引用，0x7D342A [eax+0xc] 在 ret 0x7D33FC 之后下一函数。判标量非指针。
- 任务2462/2463 均 HY4-free 请80/实17与11轮、无 OVERTIME；主会话规则 D 复算 49/49 PASS；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未做整段 detail。
