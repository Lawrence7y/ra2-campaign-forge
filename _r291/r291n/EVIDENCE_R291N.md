# R291N 证据记录（第 291 轮第八次静态本体推进）

## 一 · 开局两问与判据

问题一（Q1）：0x5d5d20 的七个直接 call 站点是否各自属于不同对象的标量虚析构，还是少数字段/类共享同一调用？

判据一：对每个直接 call 站点取最近前后 ret 为函数边界，提取该函数首个 mov dword ptr [esi], IMM 虚表安装；若七个站点映射到七个不同函数、七个不同虚表、七个不同类，则 H1（每类一个标量析构共享同一代理体）成立；否则 H0。

问题二（Q2）：0x5d5d20 是否为某个公共基类的隐藏虚槽（H1），还是被直接 call 的共享析构尾代码（H0）？

判据二：若在 988 类 / 13204 vfunc 或七个虚表原始槽中出现 005D5D20，或七类 RTTI 基类链中有任一祖先把 005D5D20 声明为 vfunc，则 H1 得到支持；若三通道全零且函数体是直接 call 可达的共享尾代码，则 H0。

## 二 · 实测基准

EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；insn.tsv 1392706 行严格升序；symbols.json 988 类 / 13204 vfunc / 954 vtable_va；IMAGE_BASE 0x400000。

## 三 · Q1 结论 H1：七个站点七类一一对应

| call 站点 | 函数窗口 | 虚表安装 | 虚表 | 类 |
|---|---|---|---|---|
| 0x5c0fe9 | 0x5c0fd3..0x5c1001 | 0x5c0fe3 | 0x7ee184 | MultiplayerBattle |
| 0x5c5e49 | 0x5c5e33..0x5c5e61 | 0x5c5e43 | 0x7ee424 | FreeForAll |
| 0x5c61a9 | 0x5c6184..0x5c61c1 | 0x5c61a3 | 0x7ee50c | MultiplayerManBattle |
| 0x5c9449 | 0x5c943f..0x5c9461 | 0x5c9443 | 0x7ee5f4 | Megawealth |
| 0x5cabd9 | 0x5cabc4..0x5cabf1 | 0x5cabd3 | 0x7ee6fc | MultiplayerSiege |
| 0x5cb549 | 0x5cb532..0x5cb561 | 0x5cb543 | 0x7ee814 | UnholyAlliance |
| 0x5c179a | 0x5c163f..0x5c17a2 | 0x5c16e9 | 0x7ee3b0 | ?$VectorClass@PAVCoopCampaignClass@@ |

七个函数、七个虚表、七个类全部互异，每类恰一直接 call；另有六个 jmp 目标 0x5d5d20。注意异质性：前六个是 MultiplayerGameMode 派生标量析构（vfunc_count 52），第七个是 VectorClass 模板类（vfunc_count 7），H1 仅指「每类一站点」的映射形态，不声称七类同构。

反控：错位 0x5c0fea / 0x5c5e4a / 0x5c61aa / 0x5c944a / 0x5cabda / 0x5cb54a / 0x5c1799 / 0x5c179b 的 call-target 引用全 0；灵敏度 0x7ee5f4 映射 Megawealth。

## 四 · Q2 结论 H0：共享析构尾代码，非虚槽

- 全 symbols.json 988 类 13204 vfunc 中 005D5D20 命中 0；005D5D21..005D5D2F 命中 0。
- 七个虚表的原始 PE 槽（RVA→文件偏移映射）均无 005D5D20；扩展到全部 954 个 vtable 槽仍为 0。
- 七类 RTTI 基类链递归三层（含共同祖先 MultiplayerGameMode，vtable_va 0x7eed60）中 005D5D20 命中 0。
- 0x5d5d20 函数体 0x5d5d20..0x5d5dad 共 55 条指令，以 ret 结束；含 3 处寄存器间接 call、2 处 [ecx] 零偏移、0 处 [ecx+非零]。函数体首条有效指令 mov dword ptr [esi], 0x7eed60，随后遍历 [esi+0x18] 计数与 [esi+0xc] 数组并对非空元素 call dword ptr [edx]，是遍历元素并调用虚析构的共享尾代码。
- 0x5d5d20 作为 call/jmp 目标共 13 处（7 call + 6 jmp）。

判据纠正：调度卡原写 0x7eed60 为 vfunc 敏感性对照，实测 0x7eed60 在 vfunc 中命中 0，在 vtable_va 中命中 1（MultiplayerGameMode，52 vfunc），操作数安装 3 处（0x5d5be1 / 0x5d5d29 / 0x5d7f26），call/jmp 目标 0。cardB 与审计均如实纠正此措辞，结论只依赖 vtable_va 通道。

## 五 · 子代理与主会话复算

- 卡 R291N-A（task 1161，hy4flash-free/exec，申请 80 轮，实跑 6 轮，num_turns 11）交付 cardA.py 9509 字节 / cardA.txt 6696 字节，24/24 自测 PASS，VERDICT H1。
- 卡 R291N-B（task 1162，hy4flash-free/exec，申请 80 轮，实跑 11 轮，num_turns 29）交付 cardB.py / cardB.txt，22/22 自测 PASS，VERDICT H0。
- 审计卡（task 1163，deepseek/audit，申请 50 轮，num_turns 1，elapsed 13.28 分，出现 OVERTIME 标注）交付 audit.txt 384 行，SUMMARY PASS=11 FAIL=1 UNDETERMINED=0。
- 审计唯一 FAIL（C1）：cardB.py 源含 1 个字面反引号。主会话已在 R17_LEAD_BASELINE/cardB.py.r291n_fix_20261202T180415.bak 独占备份旧 sha 2989ae40... 后，替换为 chr(96)，修复后 cardB.py 15857 字节、0 CR / 0 反引号、py_compile 通过。
- 审计结论经主会话 lead_recalc.py 独立复算：22/22 PASS，覆盖 PE sha、insn 行数和升序、988 类/13204 vfunc、13 refs/7 call/6 jmp、七个函数窗口与虚表类映射、错位反控、灵敏度、005D5D20 全库零命中、RTTI 基类链零命中、954 PE 虚表槽零命中、函数体 55 指令、四产物字节卫生。

## 六 · 边界

静态证据只能证明 0x5d5d20 的调用点形态、vfunc 零命中与共享尾代码结构；七个对象在运行期的具体来源、每个标量析构的分配点与工厂链、VectorClass 元素运行期实例仍属动态项，须 win-main 派单，静态轮不得升格。
