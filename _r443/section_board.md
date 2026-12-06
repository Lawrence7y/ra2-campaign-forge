## R443 · 2026-12-06 · 0xB78B90/88 读取函数上游对象来源 H1 与 0xB782C4 下游语义 H3
- 2465 Card A（HY4-free 请80/实14轮2.05min）：修正边界 0x7D02B0 为上一函数尾、真入口 0x7D02BE；EAX=[0xB78B90]、ECX=[0xB78B88] shl 0xf，0x7D0308 二级解引用 + 0x7D030B 83a488c400000000，无栈参/ecx-this，判全局槽派生基址 H1；0xB78B8C 字面 4 处独立 H2，反控 0xB78B8E 零命中。
- 2466 Card B（HY4-free 请80/实16轮2.35min）：0x7C9442 体 16 指令首 ret 0x7C946D，cmp [esp+4],-0x20 后 JA 无符号短路，两直接调用点 0x7C8E1D/0x7C943A；0x7C946E 16B 对齐结构、0x7D06E8 经 [0xb782c8] 间接回调，主会话纠正 JA 语义后判 H3 混合不升格。
- 主会话 _r443/verify_cards.py 70/70 PASS；看板 249 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
