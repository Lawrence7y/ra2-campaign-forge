## §1780（2026-12-06 · R445）
- 0x7CF7E8 上游赋值 H2：0x7C93E0 不是函数入口（直接 E8 xref=0），真入口 0x7C93E8 xref=172；esi 来自 [esp+8]、eax 来自 0x7CF7BD 返回但写回前重载为 [ebp+8]，两者无唯一构造/分配链，只证明布局等价，不证明对象身份同源。
- 0xB78B90/0xB78B88 写入完备性 H1：字面计数 21/8，0xB78B90 三处额外清零写 0x7CF79C/0x7CFE08/0x7D0387，0xB78B88 唯一写 0x7CFB08；FF15/FF25/LEA_ABS 零命中，状态槽解释补强。
- 任务2471/2472 均 HY4-free 请80/实17与39轮、无 OVERTIME；主会话规则 D 复算 30/30 PASS；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未做整段 detail。
