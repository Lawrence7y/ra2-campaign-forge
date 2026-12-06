## ACF · R17 第 443 轮（2026-12-06）· 0xB78B90/88 读取函数上游对象来源 H1 与 0xB782C4 下游语义 H3
- 2465 S443-R443-A HY4-free 请80/实14轮：修正边界为 0x7D02BE 真入口（0x7D02B0 是上一函数尾），EAX 由 [0xB78B90]、ECX 由 [0xB78B88] 装入，0x7D0308 二级解引用后 0x7D030B 索引写，无栈参/ecx-this，判全局槽派生基址 H1；第三槽 0xB78B8C 四处引用独立 H2。
- 2466 S443-R443-B HY4-free 请80/实16轮：0x7C9442 体 16 指令首 ret 0x7C946D，直接调用点仅 0x7C8E1D/0x7C943A；callee 0x7C946E 有 16B 对齐、0x7D06E8 经 [0xb782c8] 间接回调；主会话纠正 JA 无符号短路语义，静态不足唯一归类判 H3 混合。
- 主会话 _r443/verify_cards.py 70/70 PASS；四件套 wx 备份+sha/CR 断言；C16 floor 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
