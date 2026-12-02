# R291M 证据记录（第 291 轮第七次静态本体推进）

## 一 · 开局两问与判据

问题一：0x5c179a 处对 0x5d5d20 的 call 是否是 VectorClass 元素析构的可复用惯用法，还是一次性站点？

判据一：若存在至少两个不同函数共享「mov [reg+offset], VTABLE + call 0x5d5d20」形态且落在循环内，则 H1（可复用）成立；否则 H0（一次性）。主会话补充判据：7 个直接 call 站点中，六个标量虚析构用 mov [esi], IMM（紧邻 6 字节内），仅 0x5c179a 用 mov [edi+0x58], 0x7ee390（37 字节前）；若 offset 形态唯一，则 H0。

问题二：0x7ee390、0x7ee3b0、0x7e4db8 三个虚表是否属同一 VectorClass 模板族，RTTI 与 vfunc 是否一致？

判据二：symbols.json 三记录均为 VectorClass 实例、vfunc_count=7、PE 槽逐字匹配、RTTI COL/pTD 一致，则 H1 成立。

## 二 · 实测基准

- EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- insn.tsv 1392706 行、地址严格升序；symbols.json 988 类、13204 vfunc、954 vtable_va。
- ImageBase 0x400000；PE 五段 .text/.rdata/.data/.rsrc/.detour。

## 三 · 问题一结论 H0（一次性站点）

13 站 = 6 jmp + 7 call，地址与 R291L 全等。7 个直接 call 站点中，六个标量虚析构（0x5c0fe9 / 0x5c5e49 / 0x5c61a9 / 0x5c9449 / 0x5cabd9 / 0x5cb549）在 call 前 6 字节内安装 mov [esi], IMM；唯一例外 0x5c179a 在 call 前 37 字节处 0x5c1775 写 mov dword ptr [edi+0x58], 0x7ee390，随后 0x5c178f mov [edi+0x5c],ebx、0x5c1794 mov byte [edi+0x65],bl、0x5c1797 mov [edi+0x60],ebx，再 call 0x5d5d20。

0x5c1775 所在函数 0x5c163f..0x5c17a2（127 条指令），含 4 个向后跳转（0x5c168f/0x5c16b8/0x5c173b/0x5c1770）与 7 处 operator delete 0x7c8b3d 调用，属 MPCooperative 类析构循环（初始 mov [edi],0x7ee27c）。call 0x5d5d20 位于循环出口之后，不在循环体内，且无 test[esp+8],1、无紧邻 delete、无 ret 4 标量析构尾。

0x7ee390 全 PE 出现 7 次（6 次 Memory install + 1 次 mov edi IMM），0x7ee3b0 出现 4 次，0x7e4db8 出现 83 次。但 0x7ee390 的 6 次安装分布在 0x5c1775 与 0x5c58a6/0x5c58f6/0x5c5a48（Three 模板析构）及 0x69bdac/0x69c469（栈上构造），均非「循环内 offset 安装 + call 0x5d5d20」的同构形态。主会话 48 项复算中 offset 形态唯一性测试通过。

反控：错位 0x5c1799 / 0x5c179b 对 0x5d5d20 的 call-target 引用为 0；敏感性对照 0x7ee5f4 映射 Megawealth。

## 四 · 问题二结论 H1（共享 VectorClass 模板族）

| 虚表 | 类 | vfunc_count | PE 槽匹配 | RTTI COL | 错位对照 |
|---|---|---|---|---|---|
| 0x7ee390 | ?$VectorClass@PAUNodeNameType@@ | 7 | 7/7 | 0x8063d8 | 0x7ee391 无匹配 |
| 0x7ee3b0 | ?$VectorClass@PAVCoopCampaignClass@@ | 7 | 7/7 | 0x806240 | 0x7ee3b1 无匹配 |
| 0x7e4db8 | ?$VectorClass@H | 7 | 7/7 | 0x7fcdb0 | 0x7e4db9 无匹配 |

三虚表共享同一 7 槽 vfunc 签名模式，任一槽均不指向 0x5d5d20 或 0x5c163f..0x5c17a2 区间。全 symbols.json 中 VectorClass 类 404 个，其中 395 个（97.8%）vfunc_count=7。三者的 RTTI CHD 各含一个基类，基类 TD 名与自身相同。

两问互补：同一泛型 VectorClass 虚表族，但调用点惯用法不同——标量虚析构六对使用 [esi] 紧邻安装，第 13 站使用 [edi+offset] 远距离安装且处于 MPCooperative 析构循环尾部。

## 五 · 子代理与主会话复算

- 卡 1157（task_id 1160，hy4flash-free/exec，申请 80 轮，实跑 9 轮）交付 cardA.py 14388 字节 / cardA.txt 23187 字节，26 项自测 23 PASS / 3 FAIL，三项 FAIL 均为 H0 假设自检（loop_idiom_site_count 期望 1 实测 0），非脚本错误。
- 卡 1158（task_id 1161，hy4flash-free/exec，申请 80 轮，实跑 8 轮）交付 cardB.py 9097 字节 / cardB.txt 40485 字节，32/32 自测 PASS。
- 卡 1159（task 1162，deepseek/audit，申请 50 轮）状态见收口；所有审计结论由主会话 lead_recalc.py 独立复算。
- 主会话 lead_recalc.py 48/48 PASS，覆盖 EXE sha、PE 头、insn 行数/升序、988 类/13204 vfunc、三虚表类归属与 PE 槽逐字比对、7 直接 call + 6 jmp、offset 安装唯一性、错位对照、编码控制、卡 B 独立性。

## 六 · 边界

静态字节不推断运行时对象类型或调用落点；第 13 站所属运行期对象分配点、容器来源、第 4 参数精确 C++ 类型仍未取得，须 win-main 动态派单。三虚表的 RTTI 链仅证实静态类族归属，运行期具体模板实例与元素数量不可从静态 data 判定。

## 七 · 跨家族审计与主会话复算订正（卡 1162）

卡 1162（deepseek/audit，申请 50 轮）产出 _r291/r291m/audit.txt 130 行，SUMMARY PASS=8 FAIL=3 UNDETERMINED=0。主会话逐项复算结论如下：

- A1 FAIL 成立：cardA.txt 的 INSN_TSV_ROWS=1392705，实测 1392706（首行 401000 为真实指令，无表头）。cardA 脚本错误跳过首行。
- A2 FAIL 成立：cardA 的 MEMORY_INSTALLS 全为 0，实测 0x7ee390=6（含 0x5c1775）、0x7ee3b0=4、0x7e4db8=83；根因是 cardA 正则锚定 mnemonic 列而 TSV 的 operands 在第四列。
- C1 FAIL 成立：cardA.py/cardB.py 源中含 2/1 个反引号；主会话已备份至 R17_LEAD_BASELINE/cardA.py.r291m_fix_20261202.bak 与 cardB.py.r291m_fix_20261202.bak，改为 chr(96) 与单引号字面，修复后两脚本 py_compile 通过、四文件均 0 CR / 0 反引号。cardA.txt/cardB.txt 原本即 0 反引号。
- X1 成立：cardA.py 在审计期间被并发改写（审计固定 sha 814e760f...，当前 sha 0ee333e2...），因此审计的 cardA 判定只对其快照有效；所有本轮结论以主会话 lead_recalc.txt 的实测快照为准。
- X2 成立但需限定：cardA 自测 23/26，3 项 FAIL 正是 H0 的自检否证项，故 H0 不能由 cardA 自测授权；主会话以独立判据（7 个直接 call 中 offset 安装唯一性）复算 48/48 PASS，H0 结论由主会话复算授权。
- X3 不成立：主会话复算 cardA.txt 末两行的 verdict/RESULT 均为 H0_ONE_OFF，审计所谓 H0_ONE_OF 系误读。
- X4 成立：cardA CONST/MEMORY_INSTALLS 全 0 与 A2 同源，已由主会话实测订正。
- X5 成立：cardB 的 H1 与审计逐项复算一致（3 目标、3 精确匹配、7/7 槽匹配、0 特殊命中、0 错位命中）。

全部审计员结论经主会话独立脚本复算，未直接采信审计数字。
