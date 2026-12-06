## §1778（2026-12-06 · R443）
- 0xB78B90/0xB78B88 读取函数上游对象来源 H1：修正 R442 边界假设——0x7D02B0 是上一函数尾（leave 0x7D02BC/ret 0x7D02BD），真入口 0x7D02BE a1908bb700；EAX 由 [0xB78B90] 装入作基址、ECX 由 [0xB78B88] 装入 shl 0xf，0x7D0308 二级解引用 [eax+0x10] 后 0x7D030B 83a488c400000000，无栈参/ebp 序言/ecx-this。判全局槽派生基址 H1（静态使用观察，非运行期对象身份）。
- 第三相邻槽 0xB78B8C 字面 4 处（0x7CF7AD/0x7CFAFA/0x7CFB64/0x7CFC0A），均在读函数外、无共用算术链，判 H2 独立槽；虚构反控 0xB78B8E 0 命中。
- 0xB782C4 下游语义 H3：0x7C9442 体 16 指令首 ret 0x7C946D，cmp [esp+4],-0x20 后 JA 无符号短路；两直接调用点 0x7C8E1D/0x7C943A；callee 0x7C946E 有 16B 对齐尺寸结构、0x7D06E8 经 [0xb782c8] 间接回调。主会话纠正 JA 不得作有符号 -32 上界，静态不足以唯一归类，判 H3 混合。
- 任务2465/2466 均 HY4-free 请80/实14与16轮、无 OVERTIME；主会话规则 D 复算 70/70 PASS；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未做整段 detail。
