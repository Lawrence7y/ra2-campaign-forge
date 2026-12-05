## 第 323 轮 R323H 静态本体收口
- 两问：除 0x595ce0 外是否还有 rmcache 同族字符串消费者或 0x7ed94c 派生虚表消费者；低位 owner 区 0x87cb90 至 0x87cb97 能否连接 0x7d482c 设施。判词 H1（订正）/H2。
- 规则 D：字符串族精确起点 0x82bb0c/0x82bb1c/0x82bb24/0x82bb44/0x82bb50 在 8 个严格 ret 界体命中，唯一 vptr 写仍是 0x595cf4；低区精确解码引用、写入与 LE32 指针工件均为 0。
- 免费执行 1950 wait 10 轮 7.90 分、1951 wait 26 轮 3.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 69/69 PASS，卡 A 体边界显示错误已订正。
- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323h/EVIDENCE_R323H.md。

## 第 323 轮 R323I 静态本体收口
- 两问：七个新 rmcache 体是否写候选 DynamicVectorClass vptr 并做 provenance-linked 槽分派；低位全局写入是否在同一 ret 界体流入 0x87cba0/0x87cba4 设施。判词 H2/H2。
- 卡 A：1884 个候选 vptr，七体内 decoded/raw 命中均 0；五条间接 call 仅在第一体且全 NOT_LINKED。卡 B：18 行精确引用，低全局与设施严格体完全相离，BODIES_WITH_BOTH=0，13/13 控制 PASS。
- 免费执行 1953 wait 34 轮 14.68 分带 OVERTIME、1954 wait 8 轮 2.23 分无 OVERTIME；主会话规则 D 28/28 PASS。证据 _r323i/EVIDENCE_R323I.md；无启动、无整段 detail、无动态、无门禁/FACT_INDEX 改动、无孤儿。

## 第 323 轮 R323J 静态本体收口
- 两问：两个 nearby-anchor 类是否有精确虚表安装或 vfunc 分派点；四个精确入口体是否有可区分字段级语义。判词 H1/H2。
- 卡 A：精确 decoded 与 raw 命中同为 3，均落在虚表写：0x5956cb 写 0x7ed8e4，0x5c1024 与 0x5c1067 写 0x7ee258；精确 vfunc 引用与 E8/E9 入边全为 0，四个 nearby 锚点是 ret 且只标 NEARBY_ONLY。
- 卡 B：四体分别 0x597760/0x5979f4、0x597a30/0x597cf1、0x597d60/0x597f31、0x5c10d0/0x5c10eb，vptr 命中、间接 call/jmp、精确入边均为 0，无稳定字段级签名。
- 免费执行 1956 18 轮 6.7 分、1957 27 轮 7.1 分，均申请 80 轮且均按 1 分钟等待预算标记 OVERTIME；主会话规则 D 85/85 PASS，订正卡 A NEG_B 把真实分支目标 0x5c13cb 误列为假地址的问题。
- 证据 _r323j/EVIDENCE_R323J.md；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。

## 第 323 轮 R323K 静态本体收口
- 两问：三个精确虚表安装点是否有 E8/E9 入边或可命名构造路径；三个 MapSeedClass vfunc 体是否有可区分直接调用集。判词 H1（有限）/H1。
- 卡 A：三安装点 decoded、编码 E8/E9 入边、raw LE32 全为 0（扫描 E8 68245、E9 3293 行）；strict 体 0x595674-0x59570b / 0x5c1004-0x5c102d / 0x5c1030-0x5c1087 各含一处 self-referential vtable_va 命名锚点，H1 仅据此，不证构造路径。
- 卡 B：三体 ret 界 0x5979f4 / 0x597cf1 / 0x597f31，调用集两两不同（对称差 8/11/7），dominant 0x5275c0 x16、0x5276d0 x16、0x40e320/0x7c8d20 并列 x2；+32 边界扩展集合不变。卡面把前两体 helper 写反，执行员据字节订正。
- 免费执行 1959 10 轮 5.95 分、1960 15 轮 3.02 分，均申请 80 轮且无 OVERTIME；主会话规则 D 53/53 PASS。
- 证据 _r323k/EVIDENCE_R323K.md；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。

## 第 323 轮 R323L 静态本体收口
- 两问：三个 MapSeedClass vfunc 体是否有字节级参数形态与 helper 字段差异；三个虚表安装体是否可由非虚表调用集和锚点区分。判词 H1/H1。
- 卡 A：三体行数 185/185/120，E8 直接调用 25/25/14；helper 精确调用点 0x5275c0 x16、0x5276d0 x16、0x40e320 x2、0x7c8d20 x2；参数形态、栈偏移与 helper 首字段偏移两两不同。
- 卡 B：安装体行数 55/24/34，调用集对称差 5/8/3；0x5956ec push 0x82ba48 对应 D:\ra2mdpost\MapGen.cpp，B/C 栈偏移为 0x8/0xc 与 0xc/0x14。
- 免费执行 1962 wait 28 轮 7.40 分、1963 wait 8 轮 1.78 分，均申请 80 轮且无 OVERTIME；主会话规则 D 27/27 PASS。
- 证据 _r323l/EVIDENCE_R323L.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
## 第 323 轮 R323M 静态本体收口
- 两问：三个 MultiplayerBattleTeam vfunc 体是否字节级可区分；三个 MapSeedClass vfunc 体除四个主导 helper 外的剩余 callee 是否有共享与独有区分。判词 H1/H1。
- 卡 A：三体严格 ret 界 0x5c10d0 至 0x5c10eb、0x5c1090 至 0x5c109f、0x5c10b0 至 0x5c10bf，行数 11/6/6，E8 目标 0x5d8c80 加 0x7c8b3d、0x5d8c90、0x5d8cb0，栈偏移 +8/+4/+4；卡面父类 vfunc 笔误 0x5c8c90/0x5c8cb0 由 symbols.json 更正为 0x5d8c90/0x5d8cb0。
- 卡 B：MapSeedClass 三体 E8 调用 25/25/14，排除四 helper 后剩余 14 目标（共享 8、独有 6），入口 16 字节前缀 13 种，首栈偏移 7 种，vfunc 命名命中 0；负控 B 假设假地址 0x599999 实为有效行，执行员如实报 FAIL。
- 免费执行 1965 wait 23 轮 2.83 分、1966 wait 11 轮 2.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 58/58 PASS。
- 证据 _r323m/EVIDENCE_R323M.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。

## 第 323 轮 R323N 静态本体收口
- 两问：六个单 body 独有 MapSeedClass 直接 callee 是否字节级可区分；三个 MultiplayerBattleTeam vfunc 与两个安装点是否有编码 E8/E9 或原始 LE32 字面入边。判词 H1/H2。
- 卡 A：六体严格 ret 界行数 21/80/14/42/31/17，首栈偏移 0x18/0x1c/无/0xc/0xc/0x8，入边参数装载形态 6 种，vfunc 命名命中 0；rel32 零分歧。
- 卡 B：五目标编码 E8/E9 入边与原始字面操作数引用全部为 0，全表 71538 条 E8/E9 解码与 PE 复核零分歧；三 vfunc 具名、两安装点不具名。
- 免费执行 #1968 wait 37 轮 5.33 分、#1969 wait 14 轮 2.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 68/68 PASS。卡 A 报告 0x7c91d0 有两处入边，已按真实数据记录；卡 B 执行员自修 rel32 字节序后 mismatch 归零。证据 _r323n/EVIDENCE_R323N.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
## 第 323 轮 R323P 静态本体收口
- 两问：0x528e00 与 0x7c91d0 的首个 ret 是否终止线性例程；0x7ee258 的 LE32 写入与安装点邻域是否存在寄存器间接分派点。判词 H1/H2。
- 0x528e00 首 ret 0x528ec4，后有 ret 0x528ef9 与 4 个 E8；0x7c91d0 首 ret 0x7c9229，后有 ret 0x7c9258、0x7c92cd 与 21 个内部跳转。256 字节窗口重复 8 字节 gram 分别为 2 与 1，严格体内均为 0。
- 0x7ee258 操作数与 LE32 命中均仅 0x5c1024、0x5c1067 两处 mov dword ptr [esi], 0x7ee258；邻域 124 行，call 全为 e8，唯一 jmp 为 eb02，寄存器间接点 0，静态路径不成立。
- 免费执行 1971 18 轮 4.52 分、1972 19 轮 3.95 分，均申请 80 轮且无 OVERTIME；主会话规则 D 41/41 PASS。执行员 1971 原样控制 2/5 并如实报告三项卡片前提偏差，复算逐项确认。
- 看板当前 251 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323p/EVIDENCE_R323P.md。
## 第 323 轮 R323Q 静态本体收口
- 两问：0x528e00 与 0x7c91d0 首 ret 后的 E8 调用和内部跳转是否共享尾块；0x5c0000 至 0x5c2000 内已知虚表写入邻域是否有寄存器间接分派点。判词 H2/H1。
- 0x528e00 首 ret 0x528ec4 后 4 个 E8 目标为 0x528e00、0x7b5440 两次、0x7b7140，rel32 与 PE 字节零分歧；0x7c91d0 首 ret 0x7c9229 后无 E8、17 个严格内部跳转、13 个不同目标，调用集与跳转集交集及跨体包含均为 0。R323P 的 21 跳为不同口径。
- 954 个已知虚表中 18 个在 0x5c0000 至 0x5c2000 有 42 个 LE32 store site，10 个邻域有严格寄存器间接 call 或 jmp；0x7ee258 仍为 0，仅有裸相对 jmp eb02，说明 R323P 的零间接是该类特有而非普遍现象。
- 免费执行 1974 25 轮 4.98 分无 OVERTIME，1975 26 轮 13.68 分有 OVERTIME，均申请 80 轮；主会话规则 D 41/42 PASS，唯一 FAIL 为卡片 NEG_A 前提 0x528e01 实为真实行，执行员如实报告。
- 看板 257 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323q/EVIDENCE_R323Q.md。
## 第 323 轮 R323R 静态本体收口
- 两问：0x7c91d0 首 ret 后 13 个跳转目标是否与 0x7c9258、0x7c92cd 构成同一弱连通控制流分量；0x5c0000 至 0x5c2000 内有间接点的十个虚表其 store 与间接点是否同基址且同严格体。判词 H2/H2。
- 卡 A：窗口 112 行、三处 ret、17 个首 ret 后跳转、13 个不同目标；跳转图 112 节点 28 边 84 分量，两个后续 ret 均为单点分量且与所有跳转目标不同分量，前向顺序到达不构成连通证据。
- 卡 B：10 虚表 30 个 store、15 个间接点、32 个邻域配对，零配对同时满足同基址与同严格体；0x7e1668 store esp 对间接 edx、0x7ee27c store edi 对间接 eax 为典型，静态不支持构造-分派路径。
- 免费执行 1977 14 轮 2.33 分无 OVERTIME，1978 30 轮 9.38 分有 OVERTIME，均申请 80 轮；主会话规则 D 37/37 PASS，正控字节订正后全过。
- 已先归档最早两段至 BOARD_ARCHIVE；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323r/EVIDENCE_R323R.md。
## 第 323 轮 R323S 静态本体收口
- 两问：0x7c91d0 首 ret 后 13 个跳转目标在条件跳转取双边的有向语义下能否到达 0x7c9258、0x7c92cd；邻近间接点的十个虚表是否存在同一严格体内 mov/lea 显式别名。判词 H1/H1 与 H2B。
- 卡 A：窗口 112 行、132 条有向边、13 个目标；26 个目标-返回对中 23 个可达，12 个目标到达 0x7c9258、11 个到达 0x7c92cd，仅 0x7c92c6 不到 0x7c9258；R323R 弱分量 H2 保留为不同统计口径。
- 卡 B：18 个有 LE32 store 的虚表分为 10 个有严格间接点与 8 个零间接点；32 个配对中 9 个在同一严格体有显式别名，如 0x5c0651 esp/edx 与 0x5c1677 esi/eax；8 个零间接虚表的编码 E8/E9 入边为 0。
- 免费执行 1980 18 轮 3.35 分无 OVERTIME、1981 15 轮 3.38 分无 OVERTIME，均申请 80 轮；主会话独立复算 112/13/23/32/9/0 完全一致，控制 6/6 PASS。
- 已先归档最早两段至 BOARD_ARCHIVE；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323s/EVIDENCE_R323S.md。
## 第 323 轮 R324T 静态本体收口
- 两问：R323S 九个 alias 配对是否为真实 store_base 到 indirect_base 的寄存器重命名分派路径；0x7c91d0 窗口 23 个可达目标-返回对最短路径是否必须走条件跳转取边。判词 H2/H1。
- 卡 A：0x005c0651 是 memory store，0x005c0666 和 0x005c079e 是 edx 到 edi 反向寄存器移动，0x005c1677 是 memory load；九个配对 genuine 计数 0，R323S alias 仅同体偶然共现。
- 卡 B：112 行、17 跳、13 目标、132 边、26 对中 23 可达；7 对最短路径零 taken conditional 边，属布局驱动，其余 16 对必须取至少一条条件边。
- 免费执行 1983 17 轮 2.75 分、1984 21 轮 2.32 分，均申请 80 轮无 OVERTIME；主会话 Capstone 独立复算 0/26/23/7 一致，控制各 4/4 PASS。
- 无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r324t/EVIDENCE_R324T.md。
## 第 323 轮 R326V 静态本体收口
- 两问：0x7c9232 至 0x7c9258 路径三个谓词寄存器是否有窗口内前驱写入；160 个外部 vtable store 是否有同体目的槽到间接基址装载。判词 H1/H1。
- 卡 A：0x3000 字节前驱 3910 行，三个最近写入为 0x7c920b shr ecx,2、0x7c9234 inc edi、0x7c9235 dec ecx，均 arith-on-reg；582 个引用字节锚点零失败。
- 卡 B：160 store 分 44 目的操作数、85 ret 体；16 个同体精确装载，其中 9 个 store 在 load 之前，如 0x58e16c 到 0x58e24f 到 0x58e25c；近似未命中 2956，300 个引用锚点零失败。
- 免费执行 1989 13 轮 2.93 分、1990 15 轮 5.12 分，均申请 80 轮且无 OVERTIME；主会话独立复算全控 PASS，严格顺序复算 9。
- 看板 253 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r326v/EVIDENCE_R326V.md。

## R323 / R327W - strict vtable span classification
- 主攻静态：16 个 R326V exact dest-to-base 匹配按地址顺序重分，9 strict / 7 loose。strict 四个不同 span 通过全部静态检验（0x59aa1f->0x59aaa2->0x59aaaf/0x59ac02，0x70960d->0x7096d7->0x7096e4/0x70975d），五个被无条件跳转或同槽覆盖击败。loose 七个全部 PRIOR_OTHER，零 PRIOR_VTABLE。
- 免费执行卡 1992/1993 各 30 轮、无 OVERTIME；主会话脚本复算 27 个 PE 锚点、1392706 行、两个哈希、16/9/7 计数全部 PASS，修正三处 lead 解析脚本错误后重跑。
- 产物 _r327w/EVIDENCE_R327W.md、lead_verify.py、lead_verify.out；未启动 gamemd.exe、未做整段 detail 扫描、未改门禁或 FACT_INDEX。## R323 / VPTR provenance and this-convention audit
- 本轮两问：0x59aa1f/0x70960d 的 0x7e4e78 store 是否可回溯到构造路径；四个存活间接调用是否使用 this-in-ecx 派发。判词 H1/H1。
- 卡 A：0x70960d 所在体入口到 store 无跳转，精确槽写、0x477be0 构造器调用与 lea ecx 对象指针成立，判 ENTRY_PATH_VPTR；0x59aa1f 体有三条前置跳转但不跳过 store，严格判 TEMPORARY_LOCAL。
- 卡 B：0x59aaaf、0x59ac02、0x7096e4、0x70975d 均有近邻 ecx 设置，edx 仅作 [edx+8] 或 [edx+0x3c8] 调用基址，无参数化使用，四处 THIS_DISPATCH。
- 免费执行卡 1996/1997 各申请 80 轮，实际 15/14 轮、4.55/2.90 分、无 OVERTIME；主会话独立复算全部通过并修正五处解析缺陷。
- 产物 _r323/EVIDENCE_R323_VPTR_THIS.md、_r323/lead/ruleD_recompute.py；证据文件零 CR/零反引号；未启动 gamemd.exe、未做整段 detail 扫描、未改门禁或 FACT_INDEX。
## R323S2 / 静态本体：虚表槽位与构造器同族写入
- 两问：0x7e4e78 是否可命名为具体 RTTI 类且 +8、+0x3c8 调用可定位；0x477be0 与另外两处 0x7e4e78 store 是否构成基类先写、派生类后写的静态同族证据。判词 H1/H1。
- PE 0x7e4e78 七槽与 symbols.json 的 ?$DynamicVectorClass@H 精确一致，+8 目标为 0x477e10、vfunc 索引 2；+0x3c8 对 0x7e4e78 与 0x7e4db8 均 OUT_OF_RANGE，不主张运行期目标。
- 0x477be0 在 0x477bf8 写 0x7e4db8，先于 0x477c0e 与 0x477c27 两个 ret；0x4779d9..0x477a65 与 0x477dab..0x477e0a 两体均有 ecx-to-esi 与先 0x7e4db8 后 0x7e4e78 的写入。
- 免费执行卡 1999 20 轮 3.57 分、2000 12 轮 2.73 分，均申请 80 轮且无 OVERTIME；主会话流式规则 D 复算全部 PASS。
- 看板 200+7=207 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S2.md。
## R323S3 / 静态本体：双 store 路径与剩余构造器同族核验
- 两问：0x66a9d6 与 0x66af05 的 0x7e4e78 store 是否互斥分支；0x4887b1/0x5c14e1/0x5c150b/0x6f43d1 是否具构造器同族配对写入。判词 H2/H2。
- 卡 A 复算：共同 ret 体 0x6691ce..0x66b8ee，两 store 之间 38 个 diverting branches 全部在 0x66af05 前重汇合，0 个逃逸；同体 dword ptr [ebx] 写四处，静态地址序为 0x66a9d6、0x66a9dc、0x66af05、0x66af0b。
- 卡 B 复算：四个剩余 store 均有干净 ret 边界，但先 0x7e4db8 后 0x7e4e78 配对写入为 0；全表 0x7e4db8 命中 101、0x7e4e78 命中 26；0x7e4e78 七槽与 symbols.json 的 ?$DynamicVectorClass@H 精确一致。
- 严格体校正：0x477be0 自身 ret 界内只有 0x7e4db8 写入、无 0x7e4e78 写入；0x4779d9 与 0x477dab 保持配对模式。
- 免费执行卡 2002 69 轮 9.52 分带 OVERTIME、2003 12 轮 4.18 分无超时，均申请 80 轮；主会话规则 D 流式复算 18 项全 PASS。
- 看板 199+6=205 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S3.md。
## R323S4 / 静态本体：0x477be0 直接被调用体与共同体调用点槽位
- 两问：0x477be0 缺失的 0x7e4e78 是否来自直接被调用体；0x66a9d6/0x66af05 共同体的调用点及两组配对写入是单槽两阶段还是两对象槽。判词 H2/H2。
- 卡 A 复算：0x477be0 严格 ret 体 0x477be0..0x477c0e 零直接调用，只有 0x477bf8 的 0x7e4db8；分支尾 0x477c15 调用 0x7c8e17，该体零 vtable store；对照 0x4779d9/0x477dab 在严格体内联写 0x7e4e78。
- 卡 B 复算：两调用点 0x52d132/0x668f56 均到 0x6691e0；四处写入基址 EBX 来自 ESP，调用者 this 与压入参数不同；父槽偏移 ESI+0x6cc 与 ESI+0x734；0x7e4e78 与 0x7e4dd8 映射不同符号类。
- 免费执行卡 2005 38 轮 5.88 分、2006 16 轮 3.82 分，均申请 80 轮且无 OVERTIME；主会话规则 D 流式复算 24/24 PASS。
- 看板 206+5=211 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S4.md。
## R323T / 静态本体：父槽 vptr 调用对等与下游 ret 闭包
- 两问：0x6cc 与 0x734 父槽是否有各自 vptr 初始化对等；0x477be0 下游直接 E8 闭包是否补写 0x7e4e78。判词经规则 D 纠正为 H1/H2。
- 卡 A 纠正：0x665fe8 与 0x66607d 为两个不同 call 0x477be0，分别紧邻 0x665ff9 的 ESI+0x6cc 与 0x66608e 的 ESI+0x734 写入，均在父体 0x665647..0x667a26；执行卡 H2 口径过窄，主会话复算 24/24 PASS 后改判 H1。
- 卡 B 维持：执行卡与审计卡的直接 E8 可达闭包均无 0x7e4e78 store、无同基址配对；主会话规则 D 32/32 PASS。
- 免费执行卡 2008 38 轮 7.83 分、2009 20 轮 7.00 分，审计卡 2010 18 轮 4.27 分，均申请 80 轮且无 OVERTIME。
- 看板 212+5=217 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323T.md。
## R323U / 静态本体：构造调用对等的上游边界与槽写编码
- 两问：0x665fe8 与 0x66607d 是否有更上层直接 E8 调用者；两条父槽写指令是否仅位移不同。判词 H3/H1。
- 1392706 行中到两个对等地址的直接 E8 调用均为零；ret 边界可界定，故 H3 不是解码失败，也不声称运行期不可达。
- 父体 0x665647..0x667a26 有 53 个到 0x477be0 的调用、2 个目标槽写、55 个 0x7e4dd8 写；0x665ff9 与 0x66608e 均为 C7 86 加 disp32 与立即数 0x7e4dd8，仅 disp32 不同，窄区间无 ESI 重写与 ret。
- 免费执行卡 2012 15 轮 2.23 分、2013 11 轮 2.95 分，审计卡 2014 11 轮 3.32 分，均申请 80 轮且无 OVERTIME；主会话规则 D 35/35 PASS。
- 看板 218+5=223 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323U.md。
## R323V / 静态本体：父槽构造对等的入边边界与写入序列
- 两问：两个构造调用对等 0x665fe8/0x66607d 是否有静态可界定入边；55 个 0x7e4dd8 写入是否构成固定小位移集。判词 H3/H2。
- 1392706 行中直接 E8、操作数引用、原始 LE32、符号 VA 与可解析间接 call/jmp 入边均为零；27347 条间接行无法静态命名两个对等地址，故 H3 是静态边界结论，非运行期不可达断言。
- 父体 0x665647..0x667a26 内 1628 行、53 个 0x477be0 调用、2 个目标槽写、55 个 0x7e4dd8 写；55 个不同有效位移，0x6cc 与 0x734 各一次且地址序相邻，两段构造到槽写窄区间均干净。
- 免费执行卡 2016 18 轮 3.00 分、2017 33 轮 4.20 分，审计卡 2018 1 轮 13.22 分带 OVERTIME，均申请 80 轮；主会话规则 D 32/32 PASS。
- 看板 224+5=229 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323V.md。
## R323W / 静态本体：间接调用来源与父体替补构造调用
- 两问：全部间接 call/jmp 是否能静态绑定到 0x665fe8 或 0x66607d；父体 55 个 vptr 写是否来自单一固定步长的 0x477be0 构造例程。判词 NO_BOUNDED_ROUTE / REFINE。
- 27347 行间接调用拆为 19335 寄存器基址、4212 绝对 dword ptr、3800 裸寄存器；0x556519 rep 前缀调用已计入。零行按字面量或最近写来源绑定两个 peer，父体内零间接行。
- 55 个立即数 0x7e4dd8 写具有 55 个不同位移，55/55 PE 字节匹配；最近前置构造调用 53 次为 0x477be0、2 次为 0x477db0（0x66713f 与 0x667162），调用到槽距离 5/11/17/18/25 字节，固定步长假设被否证。
- 免费执行卡 2020 18 轮 3.82 分、2021 21 轮 5.40 分，审计卡 2022 15 轮 2.38 分，均申请 80 轮且无 OVERTIME；主会话规则 D 复核 33/33 PASS，发现审计也独立指出卡片 B 漏掉两处 0x477db0。
- 看板 230+5=235 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323W.md。
## R323X / 静态本体：替补构造槽归属与绝对派发带
- 两问：0x66713f 与 0x667162 两处 0x477db0 前置 vptr 写是否属于独立 peer 类；绝对 dword ptr 间接派发单元落在 0x7e1100..0x7e1400 是否绑定两个构造 peer。判词 H2 SAME_OBJECT / NO_BINDING。
- 四个构造调用点 0x665fe8、0x66607d、0x66713a、0x66715d 的 lea ecx 均来自唯一 ESI 基址 0x66565c；db0 槽 0x13c8 与 0x13f0 由 0x66714a 和 0x667157 标量写连入同一对象尾部，0x1c 步长在 be0 组出现 35 次。
- 1460 行绝对间接调用读取 190 个 .rdata 单元，全部 LE32 落在 .text 范围，零命中 0x665fe8、0x66607d、0x477be0、0x477db0 及假控；符号零重叠。审计同意并指出按指令地址字面解释该带为空 H3。
- 免费执行卡 2024 55 轮 6.03 分、2025 19 轮 3.32 分，审计卡 2026 37 轮 4.30 分，均申请 80 轮且无 OVERTIME；主会话规则 D 复核 48/48 PASS，修正了卡片 A 的循环步长论证。
- 看板 236+5=241 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323X.md。
## R323Y 静态主攻与四件套

- 问题一：0x477db0 与 0x477be0 严格函数体是否初始化不同字段族。裁定 H1：0x477db0 体 0x477da8..0x477e0a 共 32 行、11 条 esi 内存写；0x477be0 体 0x477bd9..0x477c0e 共 22 行、6 条写。仅 0x477db0 写 0x7e4e78、[esi+0x14] 立即数 0xa 和 [esi+0x10] 立即数 0，故字段族不同。
- 问题二：0x66714a 与 0x667157 是否同一 esi 父对象尾字段。目标侧 H1，来源侧 H3：两处均写 esi 偏移 0x13e8 和 0x13ec，父体内各 1 次写、0 次读、无虚表样立即数；但最近全源寄存器写入是 0x665663 xor ebx, ebx 和 0x6664e3 mov ebp, 0x3ff00000，源流仍未决。
- 免费 HY4 执行卡 2028 16 轮 3.65 分钟、2029 18 轮 1.93 分钟、审计卡 2030 22 轮 4.05 分钟，均申请 80 轮且无 OVERTIME；审计卡 A AGREE，卡 B DISAGREE H3。主会话规则 D 独立复算 _r323/lead/ruleD_recompute_y.py 33/33 PASS。证据 _r323/EVIDENCE_R323Y.md。
- 看板 242+4=246 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
## R323Z 静态主攻与四件套

- 问题一：0x665663 xor ebx,ebx 与 0x6664e3 mov ebp,0x3ff00000 是否为两处 store 的最后线性写入。裁定 H1 仅线性序：父体 1628 行、44 次 ebx/ebp 写，两 store 前最近写入确为这两处，但中间有 105 与 56 条跳转/调用/ret，不证明支配。
- 问题二：[esi+0x10]/[esi+0x14] 是否连到尾字段。裁定 H2：0x477db0 写 [esi+0x14],0xa 与 [esi+0x10],0；父体 0x66567c/0x66567f 写这两个偏移，另有 0x13e8/0x13ec 尾字段，四个位移各 1 写 0 读且无 0x7e 样立即数，旧 H1 猜测被否决。
- 免费 HY4 执行卡 2032 29 轮 5.70 分钟、2033 11 轮 3.58 分钟，均申请 80 轮且无 OVERTIME。主会话规则 D 复算 25/25 PASS、终检 31/31 PASS；Card B 摘要行数偏差已归因于首稿跳过首行，最终 result 与字节级计数均为 1392706。证据 _r323/EVIDENCE_R323Z.md。
- 看板 248+6=254 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
## R323AA 静态主攻与四件套

- 问题一：全语料中 base esi 且位移 0x10/0x14/0x13e8/0x13ec 的访问是否仍限于父体四次写入。裁定 H1：共 3769 条，写 1623、读 1939、其他 207，父体外 3765；0x66fe06 与 0x66fe0c 读出尾字段，0x66fe26 以 fstp 写 0x13e8，旧结论仅适用于严格父体。
- 问题二：0x665663 与 0x6664e3 是否在解码 CFG 中支配两处 store。裁定 H1：排除首条 ret 后有 111 块、112 边、111 可达块，一次迭代收敛；两 writer 均支配对应 store，store 同在 B105 且只有 B104 一条进入边。该结论不含动态执行序。
- 免费 HY4 执行卡 2035 26 轮 8.78 分钟（最小预算 8 分钟，标记 OVERTIME）、2036 24 轮 3.87 分钟，审计卡 2037 15 轮 4.65 分钟，均申请 80 轮。主会话规则 D 复算 27/27 PASS；审计同意两张执行卡，并指出 fstp 按严格语义应算存储。证据 _r323_aa/EVIDENCE_R323AA.md。
- 看板 254+4=258 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。

## R323AB 静态主攻与四件套

- 问题一：0x66fe06、0x66fe0c、0x66fe26 是否落在单一 ret 界定体并与父体尾字段同属一条静态基址链。裁定 H1：共同体 0x66d527..0x671e8b 共 5069 行、两条边界 ret；esi 于 0x66d547 一次建立，至 0x66fe26 无基址重写；全库 base esi 的 0x13e8/0x13ec 恰好 5 行，父体 2 写、消费体 3 次访问，位移字节一致。
- 问题二：0x7e4e78 与 0x7e4db8 的 PE 槽字节和直接调用交叉引用是否支持既有虚表与构造体结论。裁定 H1：0x7e4e78 七槽匹配 ?$DynamicVectorClass@H，修正锚点 0x477df3/0x477df9/0x477e00 精确唯一，七槽目标零直接调用，消费体内无槽目标或构造锚点。
- 免费 HY4 执行卡 2039 19 轮 3.53 分钟、2040 12 轮 1.65 分钟，审计卡 2041 23 轮 3.93 分钟，均申请 80 轮且无 OVERTIME。主会话规则 D 复算 51/51 PASS，反控 49/51 PASS；审计同意两卡但先修正自身两处脚本分类错误。证据 _r323_ab/EVIDENCE_R323AB.md。
- 看板 260+4=264 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
## R323AC 静态主攻与四件套
- 问题一：三个严格消费者体能否从 RTTI 描述符具名 12 字节记录设施。裁定 H3：三体 105/57/102 行内零解码 vptr 写、零 RTTI 命名命中、七条全局引用与 84 条地址引用；符号库 4174 命名候选与 1285 间接命名地址均未被严格体解码操作数绑定，PE 邻近字符串零命中。
- 问题二：0x66d547 mov esi,ecx 是否支配三处尾访问。卡判 H2，因体内另有 0x671e41 与 0x671e86 两条 esi 写；主会复算确认更窄事实：在 319 块、538 边且全可达的 ret 片段中 writer 块支配全部三个尾访问块，两条后续写在尾访问线性位置之后。
- 免费 HY4 执行卡 2043 15 轮 9.15 分带 OVERTIME、2044 10 轮 3.77 分，审计卡 2045 20 轮 3.68 分且 8/8 AGREE，均 magpie-anthropic work/cn:hy4flash-free；主会规则 D 19/19 PASS 并复核审计哈希与零 CR 零反引号。
- 看板归档最早两段至 245 行后追加本条，CR=0；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/ac/EVIDENCE_R323AC.md。

## R324 静态主攻与四件套

- 问题一：ret 界定片段 0x66d527..0x671e8b 中 0x66d547 写块是否被条件 esi/ecx 定义或 may-clobber 路径绕过。裁定 H1：5069 行、3 条 esi 写、982 条 ecx 写、983 条条件写、719 次直接 call、65 条直接 jmp、0 条寄存器间接 call/jmp；主会 CFG 1012 块 2042 边且全可达，写块在三个尾访问支配集中，移除写块后 0 条条件定义可达尾块。卡 A 的 1014 块 2044 边为另一 leader 口径，两者结论一致。
- 问题二：四个全局地址 0x87cb98/0x87cb9c/0x87cba0/0x87cba4 的严格 owner 与计数写入。裁定 H2：13 条精确引用、5 个 owner；0x87cba4 有 3 读 0 写且分属 3 个 owner，0x87cb98/0x87cb9c 各 4 读 0 写分属 2 个 owner，0x87cba0 有 2 读 0 写分属 1 个 owner；两个 owner 建立基址寄存器。PE 实值 3/7/120/10；旧正控地址缺失、低 0x100 同操作数行如实保留。
- 免费 HY4 执行卡 2047 18 轮 1.98 分、2048 23 轮 6.08 分，审计卡 2050 21 轮 2.63 分，均申请 80 轮且无 OVERTIME；2049 为过期卡身份同会话内替换。主会规则 D 42/42 PASS，反控 40/42 PASS，审计 10/10 AGREE。
- 看板先归档最早两段后追加本条，CR=0；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r324/EVIDENCE_R324.md。

## R325 静态主攻与四件套
- 问题：读取 0x87cba4 的三个严格 owner 的 caller body 是否有非精确或寄存器间接写入同一计数全局。结论 H1-no：零精确写，三行仍为读；0x7d4b2c、0x7d4b46、0x7d5971 的寄存器间接写指向 0x87cb98/0x87cb9c 所指的 12 字节记录数组，不是全局计数槽。
- 免费 HY4 执行卡 2052 17 轮 7.25 分钟、2053 46 轮 5.03 分钟，审计卡 2054 30 轮 3.60 分钟，均申请 80 轮且无 OVERTIME；审计 4 AGREE 1 DISAGREE 0 UNSUPPORTED。
- PE 锚点 0x87cb90 映射文件偏移 0x47cb90，前六个 dword 为 8/0/3/7/120/10，四个目标 dword 为 3/7/120/10。主会话规则 D 复算 24/24 PASS，反控 22/24 FAIL。
- 无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r325/EVIDENCE_R325.md。
## R328 静态主攻与四件套

- 问题一：两组记录数组写入是否来自同一解码原点。裁定 H1：0x7d4b0f/0x7d4b15 与 0x7d5952/0x7d5958 均加载 0x87cb98/0x87cb9c，12 字节位移链在 0x7d4b20/0x7d4b23/0x7d4b29 与 0x7d5965/0x7d5968/0x7d596e 成形；第二组 0x7d5976/0x7d597c 尾部重载在 0x7d5971 写入之后，不冒充写前定义。
- 问题二：三处 count 读取 0x7d48de/0x7d4b96/0x7d5a32 的首个消费。裁定 H1：均为 12 字节步长 lea 对，分别为 0x7d48ea/0x7d48ed、0x7d4ba9/0x7d4bac、0x7d5a44/0x7d5a47，均在同一 owner 窗口且 ret、call、ecx 重定义之前。
- 免费 HY4 执行卡 2056 33 轮 8.62 分钟带 OVERTIME、2057 15 轮 2.55 分钟，审计卡 2058 17 轮 4.22 分钟，均申请 80 轮；主会话规则 D 85/85 PASS，反控 83/85 PASS，审计计数 2 AGREE 0 DISAGREE 2 UNSUPPORTED。
- 看板 257+6=263 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r328/EVIDENCE_R328.md。
## 第 323 轮 R323 静态本体收口
- 主攻静态：Q1 判 H2，三个 count reader 严格 ret 窗口内无 count 对对象字段 0x50 的容量比较；0x7d48e4 的字段载入进入 stride lea，0x7d48f0 比较的是循环游标。Q2 判 H1，两族字段源为 0x7d4b26 mov edx,[esi+0x50] 与 0x7d596b mov edi,[esi+0x50]，owner 内无 [reg+0x50] 目的存储。
- 免费 HY4 执行卡 task 2060 用 19 轮 3.03 分钟交付 Q1；task 2061 用 24 轮 6.02 分钟交付 Q2；审计卡 task 2062 用 10 轮 2.40 分钟交付 AGREE 6，主会话复算确认。规则 D 正向 51/51，负控 50/51。证据 _r329/EVIDENCE_R329.md。
- 看板 263 行触发归档：最早两段移入 BOARD_ARCHIVE.md；本轮追加后 STATUS_BOARD 255 行，CR 0/2952 不变。无 gamemd 启动、无整段 detail 反汇编、无动态推断、无门禁/FACT_INDEX 改动。
## 第 330 轮 R330 静态本体收口
- 主攻静态：Q1 判 H2，字段 0x50 两族写者的 esi 来源分歧：家族 1 在 0x7d4b26 前有 0x7d4a73 与 0x7d4aa4 两条 esi 定义且存在绕过 0x7d4aa4 的路径；家族 2 在 0x7d596b 前仅 0x7d58fb 一条。Q2 判 H1，0x7d48a0 存储、0x7d488d 比较与 0x7d48de 计数读取同属 owner 0x7d482b..0x7d4974，共享 0x7d4886 建立的 esi 基址。
- 免费 HY4 执行卡 2064 用 11 轮 1.92 分钟、2065 用 10 轮 3.65 分钟，审计卡 2067 用 17 轮 5.82 分钟，均申请 80 轮且无 OVERTIME；审计计数 6 AGREE 3 DISAGREE 0 UNSUPPORTED，主会复算确认三项 DISAGREE 分别关于端点标签、占位符字节与内部跳转计数。
- 规则 D 正向 62/62 PASS，负控 61/62 仅翻转语料哈希断言。看板 255 行无需归档，追加后 261 行，CR 0 不变；无 gamemd 启动、无整段 detail 反汇编、无动态推断、无孤儿，门禁/FACT_INDEX 未改。证据 _r330/EVIDENCE_R330.md。

## 第 331 轮 R331 静态本体收口
- 主攻静态：Q1 裁定 0x7d140b 与 0x7c9430 均为有界资源分配辅助，不是构造函数；0x7d140b 严格体 37 行、自身零 vptr 式立即写，0x7c9430 严格体 5 行并经 0x7c9442/0x7c946e 解码出分配族证据，vptr 式存储只在 0x7d13fc。Q2 裁定 H1 窄口径：0x7dc703 与 0x7cd904 调用后均为 pop ecx/pop ecx，之后无 eax 使用，两个严格 caller body 内 field-0x50 命中均为 0。
- 免费 HY4 执行卡 task 2069 用 24 轮 6.27 分钟交付 Q1，task 2070 用 19 轮 3.75 分钟交付 Q2，审计卡 task 2071 用 77 轮 21.47 分钟且带 OVERTIME，返回 13 AGREE 0 DISAGREE 0 UNSUPPORTED；三卡均申请 80 轮。等待命令曾超过 600 秒前台上限，最终回收成功，无孤儿残留。
- 主会话规则 D 复算 47/47 PASS，负控翻转行数断言后 46/47 PASS。审计 DISAGREE 已逐项复算：body 行数以主会话复算 26/80 为准，PE 锚点以解码行前缀为准，SUMMARY_B 反引号已去除。
- 看板 259 行无需归档，追加后 263 行，CR 0；无 gamemd 启动、无整段 detail 反汇编、无动态推断、无孤儿，门禁/FACT_INDEX 未改。证据 _r331/EVIDENCE_R331.md。
## 第 323 轮 R323-R2 静态本体收口
- 主攻静态：Q1 判 H2，0x7d13fc 是 0x7d13f8 三行 helper 内的第二条指令，全语料直接调用数为 0；三个 field-0x50 链首经 0x7d140b 和 0x7d144a 间接到达，属共享 helper 而非直接同族构造器链接。Q2 判 H1 窄口径，0x7c94b3 精确编码绝对槽调用 0x7e1278，0x7c9461 直接调用 0x7d06e8，但 0x7e1278 静态 raw32 为 0x00410c70，槽运行目标未决。
- 免费 HY4 执行卡 task 2073 用 19 轮 3.33 分钟、task 2074 用 15 轮 5.27 分钟，审计卡 task 2075 用 18 轮 5.68 分钟，均申请 80 轮且无 OVERTIME；审计 10 AGREE 4 DISAGREE 1 UNSUPPORTED，例外均为子条目，主会话复算确认。
- 规则 D 39/39 PASS，负控通过。看板 265 行触发归档：最早两段移入 BOARD_ARCHIVE.md；本轮追加后 STATUS_BOARD 257 行，CR 0/2952 不变。无 gamemd 启动、无整段 detail、无动态推断、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/r2/EVIDENCE.md。

## 第 323 轮 R323-S3 静态本体收口
- 主攻静态：Q1 判 H2。0x7d13bf 所在严格 ret 有界体经审计与主会话复算更正为 0x7d1386..0x7d13d5 共 29 行，前界 ret 0x7d1385、后界 ret 0x7d13d5；full body 内 field-0x50 读写 0、vptr 立即写 0、对已知 owner 直接调用 0，vptr 写仍只在独立 helper 0x7d13f8..0x7d140a 内的 0x7d13fc。Q2 判 H3。槽 0x7e1278 的静态 raw32 0x00410c70 无解码行，是 0x410c6b 指令 8b0d78e9a800 的末字节，不能建立严格体，也没有与 0x7d06e8 重试回调的静态调用关系。
- 免费 HY4 执行卡 task 2077 用 10 轮 2.7 分钟交付 Q1，task 2078 用 56 轮 12.17 分钟交付 Q2 且带 harness OVERTIME，审计卡 task 2079 用 37 轮 10.18 分钟且带 harness OVERTIME；三卡均申请 80 轮。审计 8 AGREE 4 DISAGREE，主会话复算确认四个 DISAGREE 均为 A 的 body 截断及审计时 B 摘要未落盘，后者已由后续 SUMMARY_B.md 补齐。
- 规则 D 44/44 PASS，负控强制翻转后 43/44 PASS 且仅 body_exact_rows FAIL。四件套追加后看板行数不超 300，CR 全数保持；无 gamemd 启动、无整段 detail 反汇编、无动态推断、无孤儿残留，门禁/FACT_INDEX 未改。证据 _r323/s3/EVIDENCE.md。
## R332 静态主攻与四件套
- 问题一：0x7cd87a 的严格 caller body 是否把 0x7d13bf helper 路径接入已知 field-0x50 家族。裁定 H2：体 0x7cd80f..0x7cd90b 共 81 行，field-0x50 访问 0、vptr 立即写 0、已知 owner 直接调用 0，调用前仅 push 0x1c。
- 问题二：0x7d1063 与 0x7d33df 到 0x7d06e8 的参数源是否与 0x7c9442 同族。裁定 H2：严格体 125 行与 54 行，均无对 0x7c9442 或 0x7c946e 的直接调用，参数由栈槽局部算术形成。
- R332-A、R332-B、R332-AUD 申请 80 轮；MAX_SUBAGENTS=0，主会话执行与独立复算，无子代理轮次与 OVERTIME。规则 D 正控 23/23、负控 3/3。看板 262 行无需归档，追加后不超 300。无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r332/EVIDENCE_R332.md。

## R333（2026-12-05）静态收口
- 主攻：Q1 H2 定长 0x1c 分配链无 ECX 指针传递；Q2 H1 全局 0x87c584 与 0xb78b9c 有写者并接入 0x7c946e 体，0xb782c4 有较弱 call-path 证据。
- 调度：任务 2082、2083、2084 分别用 63、39、24 轮，均申请 80 轮，无 OVERTIME；主会话规则 D 28/28 正控、5/5 负控；执行卡 A 前驱 ret 标签已纠正。
- 产物：_r333/EVIDENCE_R333.md；无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。

## R334（2026-12-05）静态收口
- 主攻：Q1 H2，0x1c 尺寸类项是 R6028 堆错误字符串而非具名记录；唯一 0x7d1386 调用点不消费分配器 EAX 返回值。Q2 H3，两个全局写者所在严格体无具名分配器或配置调用，0x7cf77f 的全局状态消费包装仍未具名。
- 调度：任务 2087、2088、2089 分别用 24、9、16 轮，均申请 80 轮，无 OVERTIME；主会话规则 D 46/46，审计主张复算 17/17；2089 曾两次 OOM 后限内存重跑成功。
- 产物：_r334/EVIDENCE_R334.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。

## R335（2026-12-05）静态收口
- 主攻：Q1 H2，PE 导入表确认 0x7e1278 HeapAlloc、0x7e1298 HeapCreate、0x7e1190 HeapDestroy，0x7cf77f 与 0x7cf6b1 严格体为具名堆 API 路径；Q2 H2，0x7cd885 所在 81 行严格体无 field-0x50 引用且无分配器 EAX 移交。
- 调度：任务 2091 42 轮且有 OVERTIME 备注，2092 13 轮，2093 最终报告 11 轮、harness 记 17 轮，均申请 80 轮；主会话规则 D 38/38 PASS，审计支持 H2 并纠正两处口径遗漏。
- 产物：_r335/EVIDENCE_R335.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。

## R336（2026-12-05）静态收口
- Q1 H2：0x7cf794 把 HeapAlloc 的 EAX 写 0xb78b98，0xb78b9c 是 0x7cf6ca 的 HeapCreate 句柄；0x7cf6ed 严格体以 +0xc 和步长 0x14 消费 0xb78b98，末尾走 HeapFree。
- Q2 H2：0x7cd835 GetVersion 后写 0xb781d0/0xb781cc/0xb781c8；0x7cf6b1 与 0x7d1386 起始 29 行均不读这三个全局，否定直接参数关联。
- 调度：免费 HY4 任务 2095 20 轮、2096 15 轮，均申请 80 轮无 OVERTIME；审计 2097 等待超 10 分钟转后台；其子进程仍运行时按精确 PID 终止，终止后子代理状态为失败且无结论采信。主会话规则 D 复算 PASS，排除 raw E8 假阳性。
- 产物：_r336/EVIDENCE_R336.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无门禁或 FACT_INDEX 改动。
## R337（2026-12-05）静态收口
- Q1 H2：0xb78b94 全语料 16 引用、4 个读-改-写者（0x7cf7a3/0x7cfae1/0x7cfebc/0x7d0381），a3948bb700 为 0，否定单一 writer；0x14 步长字段 +0xc 推给 VirtualFree、+0x10 推给 HeapFree 作 lpMem，页粒度区间扫描在 0x7cf7d5/0x7cf7fb/0x7cf805 得到独立佐证。
- Q2 H1：0xb781d0/0xb781cc/0xb781c8 全语料各 1 引用均为写者，读者 0；IAT 0x7e1288 解析为 GetVersion，三条写者原始编码各 1 次，读者编码 0 次。
- 调度：免费 HY4 任务 2099 22 轮、2100 20 轮，均申请 80 轮无 OVERTIME；MAX_SUBAGENTS=3 并发两卡，无审计卡；主会话规则 D 双哈希、16 引用、4 写者、29 行字段映射、读者 0 全部 PASS。
- 产物：_r337/EVIDENCE_R337.md；看板 246 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无门禁或 FACT_INDEX 改动。
## R338 · 2026-12-05 · 生产端字段与增减调用者
- Q1 H1/H2：0x7cfe1c..0x7cfecc 中 0x7cfe78 HeapAlloc 写入 [esi+0x10]，0x7cfe92 VirtualAlloc 写入 [esi+0xc]，0x7cfe44 HeapReAlloc 后 0x7cfe55 写回 0xb78b98。Q2 H1：inc 写者 0x7cfebc 唯一直接调用者 0x7cfbdf，dec1 写者 0x7cfae1 三个移除侧调用者，and 写者为重置，dec2 零直接调用。
- 免费 HY4 任务 2102 用 10 轮、2103 用 16 轮，均申请 80 轮且无 OVERTIME；主会话 25/25 PASS。产物 _r338/EVIDENCE_R338.md；看板 251 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。
## R339 · 2026-12-05 · HeapCreate 唯一写者与 0xc4 二级索引
- Q1：0xb78b9c 语料 17 引用中唯一写者 0x7cf6ca（a39c8bb700），紧跟 0x7cf6c2 HeapCreate IAT 调用；写者体 0x7cf6b1..0x7cf6e8 唯一直调 0x7cd868。插入入口 0x7cfb13 三直调 0x7c9484/0x7d0fb6/0x7d33ab；0x7cfbdf 为体内落入点零直调。
- Q2：reset 0x7cf79c 与 dec2 0x7d02be 零 rel32 直调，0x7cf799 jne 0x7cf79c 为唯一转移。0xc4 位操作 4+1 条，基址为记录 +0x10、索引 esi 或 0xb78b88、位界 0x20/0x3f，与 0x14 步长数组不同源，H1 结构部分成立、调用途径未决。
- 免费 HY4 任务 2105 用 35 轮、2106 用 17 轮，均申请 80 轮且无 OVERTIME；审计 2107 用 25 轮报 OVERTIME 且报告截断。主会话规则 D 28/28 PASS。产物 _r339/EVIDENCE_R339.md；看板 254 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。
## R340 · 2026-12-05 · CRT 入口实证与 reset/dec2 入口闭包
- Q1：0x7cd80f 为 PE AddressOfEntryPoint，RVA 0x3cd80f 加 ImageBase 0x400000；入口字节 55 8b ec 6a ff，RVA 全文件 1 次。0x7cd83f 至 0x7cd868 写四个版本全局后调用 HeapCreate 包装，R339 零静态引用保留项改判。
- Q2：0x7cf79c 仅 0x7cf799 jne 显式前驱；0x7d02be 零分支零指针，静态不可达上游未决。0x7cf7bd 更正为读取，0xb78b94 写 1 读 15。
- 免费 HY4 任务 2109 用 17 轮、2110 用 7 轮，无 OVERTIME；deepseek 审计 2111 用 21 轮报 OVERTIME，主会话规则 D 复算全 PASS。产物 _r340/EVIDENCE_R340.md；看板 258 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。
## R341 · 2026-12-05 · CRT 版本全局零读者与 0x7cf77f 上游直接调用
- Q1 H2：0xb781c8/0xb781cc/0xb781d0/0xb781d4 语料各 1 条写、零读、零取址；PE 各 1 处小端序列全在 .text 写指令内部，.rdata/.data/.rsrc/.detour/头均 0。四条写来自 GetVersion 结果拆分，判为只写 CRT 版本簿记，非游戏状态。
- Q2 H1：0x7cf77f 至 0x7cf79b 最小 ret 有界函数入口 0x7cf77f，有唯一直调 0x7cf6d1（e8a9000000，位于 0x7cf6b1..0x7cf6e8）；进入区间控制流边 0、地址指针 0；0x7cf792 test eax,eax 使 0x7cf799 jne 方向静态不可判定。
- 免费 HY4 任务 2113 用 38 轮且有 OVERTIME 17.85 对 8.0 分，2114 用 9 轮无 OVERTIME，均申请 80 轮；主会话规则 D 一脚本复算全部 PASS。
- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r341/EVIDENCE_R341.md。
