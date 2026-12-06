# R323N 静态本体证据

轮次：R323N（主会话第 323 轮内第 N 批）
日期：2026-12-05
语料：TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。全部由主会话 verify.py 重算断言，68/68 PASS。

## 待回答问题与区分观察

问题一：六个单 body 独有 MapSeedClass 直接 callee（0x526420、0x528e00、0x734e60、0x7c91d0、0x7ca422、0x7ca489）在严格 ret 界内是否各自字节级可区分，还是彼此归并。区分观察是每体严格 ret 边界与行数、入口字节、体内直接 E8 目标集合、首栈位移、以及唯一入边前八行的参数装载形态。

问题二：三个 MultiplayerBattleTeam vfunc（0x5c10d0、0x5c1090、0x5c10b0）与两个安装点（0x5c1024、0x5c1067）是否存在编码 E8/E9 直接入边或原始 LE32 字面操作数引用。区分观察是 rel32 推导的源地址集合与字面操作数匹配集合。

## 主会话规则 D 独立复算（先于执行员报告完成）

脚本 _r323n/lead/verify.py，结果 _r323n/lead/verify.txt，68/68 PASS。使用三遍流式扫描加一个受限 1609 行区间集，从未一次性把 139 万行装入双份 Python 结构；第一次脚本因双份全表结构被 cgroup OOM 杀死（exit 137），已重写为有界内存版本。复算不包含任何整段 detail 反汇编。

### 问题一实测

- 0x526420：严格体 0x526420 至 0x526463，21 行，入口 83ec148b54241833c0894104，直接 E8 目标 0x526470 与 0x7ba420，首栈位移 esp+0x18，唯一入边 0x5979ae，前八行形态 lea ecx,[esp+0x10] 加 push eax。
- 0x528e00：严格体至 0x528ec4，80 行，入口 515355568b74241c32db894c，直接 E8 目标 0x528660、0x7c8b3d、0x7c8e17、0x7ca405、0x7d468c，首栈位移 esp+0x1c，唯一入边 0x597820，前八行形态 lea ecx,[esp+0x1c]。
- 0x734e60：严格体至 0x734e80，14 行，入口 53568bf28bd985f67406c706，无直接 E8，无首栈位移，唯一入边 0x597af8，前八行形态 xor edx,edx 加 mov ecx,0x82ba2c。
- 0x7c91d0：严格体至 0x7c9229，42 行，入口 8b4c240c5785c9747a56538b，无直接 E8，首栈位移 esp+0xc，入边 0x597ea6 与 0x597ecd，前八行形态 mov [esi+0x124],ebx。
- 0x7ca422：严格体至 0x7ca45e，31 行，入口 8b4c240c56578b7c240c85c9，无直接 E8，首栈位移 esp+0xc，唯一入边 0x597e68，前八行形态 push 0x80、push eax、push esi。
- 0x7ca489：严格体至 0x7ca4ad，17 行，入口 8b4c24088b44240456668b11，无直接 E8，首栈位移 esp+8，唯一入边 0x597809，前八行形态 lea ecx,[esi+0x78] 加 push edi、push ecx。
- 六个体的行数集合 21/80/14/42/31/17 两两不同；入边参数装载形态 6 种两两不同；全部六个目标在 symbols.json 中均非具名 vfunc。裁决 H1：字节级可区分。所有 rel32 复核零分歧。不声称运行期值、动态派发、对象身份或字段语义。

### 问题二实测

- 五个目标 0x5c10d0、0x5c1090、0x5c10b0、0x5c1024、0x5c1067 的编码 E8/E9 入边计数全部为 0，原始十六进制字面操作数引用计数全部为 0。全表 E8/E9 解码一致性检查 0 分歧；对每个计算出的 E8/E9 源的 PE 字节复核 0 分歧。
- 三个 vfunc 在 symbols.json 中为具名 vfunc，两个安装点不是具名 vfunc。
- 负控：假目标 0x5c10d1 的编码入边 0；假目标 0x599999 无编码入边但确有 TSV 行 e812ecf8ff，和上轮负控设计缺陷一致，执行员与复算均按真实情况报告。
- 裁决 H2：五个目标在入边层面不可区分，且全部为零入边。此项扩展了上轮已经证明的两个安装点零入边，本轮把同一结论扩展到三个 vfunc 体。不声称运行期调用、构造路径或对象身份。

## 执行卡回收

- 1968（r323n_a，免费 HY4 执行员，申请 80 轮）：wait 37 轮，320 秒 5.33 分，无 OVERTIME，succeeded。H1，5/5 控制 PASS。产物 _r323n/cardA/evidence.py（sha256 cec55ffeb47b5d5138d3cac2a9ffce44a098582fdd543eadbc20255e355b2239）、result.txt（f9921a827141c8f1c6d7edbd068ac49300eca43e896408971580fc11396b9354）、SUMMARY_A.md（996c4334b555411f57b080a50a2d29695de5a18fc2eb19281577866e3cdaf6bc）。执行员报告一处卡片前提偏差：0x7c91d0 在三个 MapSeedClass strict body 内有两个经 rel32 校验的入向点 0x597ea6 与 0x597ecd，而非卡片文字所称 single call site；主会话复算一致，已按真实数据记录。
- 1969（r323n_b，免费 HY4 执行员，申请 80 轮）：wait 14 轮，163 秒 2.72 分，无 OVERTIME，succeeded。H2，5/5 控制 PASS。产物 _r323n/cardB/evidence.py（sha256 bdd3f5f89c9a20b18836a48f829ae9e0af6cd01b0397a91a19cd230128b806a5）、result.txt、SUMMARY_B.md。执行员报告中途修正自身 rel32 字节序错误（大端改小端），修正后 operand mismatch 从 71536 降为 0，判词 H2 不变；主会话复算独立确认 mismatch 0。
- 两卡语料哈希断言全部 PASS，六个执行产物零 CR，报告零反引号。主会话规则 D 68/68 PASS 与执行员 H1/H2 裁决完全一致。

## 边界

未启动 gamemd.exe，未做整段 detail 反汇编，未做动态取证，未修改门禁或 FACT_INDEX，未改四件套以外的历史目录，收口前确认无孤儿扫描进程。
