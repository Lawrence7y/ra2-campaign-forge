## R292 (2026-12-02) · 静态本体：0x7b5230 构造路径排除；slot2 深拷贝赋值 / slot0 初始化重置定名

卡1112 hy4flash-free/exec 23/80 轮 H2（call [edx+4] 目标不可收敛，+0x28 写站点仍 0），卡1113 hy4flash-free/exec 22/80 轮（slot2 H1 字面/语义深拷贝，slot0 H3 主证据但 Capacity 未写），卡1114 deepseek/audit 回收中。0x7b5230 是字符串构造例程，108 条中 imm 内存写 4 条全为 0、虚表写 0；0xabfda0 29 条引用、+0x28 写 0。slot2 0x5d8730 73 条含 2 allocator call 与 1 间接 call [edx+0xc]，slot0 0x5d8900 24 条写 vtable 0x7eed40 与 Items/Count/flag 清零、Capacity 未写。三槽直接调用者均 0。主会话复算 sha 3677ef4c/73201cc0/4446f4f6，PE 小窗口逐字节一致，未开整段 detail。证据 _r292/slot_semantics/EVIDENCE_R292.md。

补订：卡1114 deepseek/audit 18 轮 [OVERTIME]，主会话复算采纳 +0x28 写口径订正：0x5d58ec fstp qword ptr [0xabfdc8] 是绝对地址 0xabfda0+0x28 的真实标量写（qword 覆盖 +0x2c），卡1112 字面 +0x28 写 0 结论过窄；Q2 降级 INCONCLUSIVE，指针型 +0x28 写仍 0，Q1 与 slot2/slot0 定名不变。
## R293 (2026-12-02) · 静态本体：虚表 slot3/5/6/4 正向定名；0xabfda0 +0x28 标量化裁决

卡1116 hy4flash-free/exec 16/80 轮 +0x28 H2（写站点唯一 0x5d58ec fstp，无指针写），卡1117 hy4flash-free/exec 18/80 轮 slot3/5/6/4 定名，卡1118 deepseek/audit result 回传 killed、报告文件落盘。slot3 0x5d8110 清空/释放式 reset（19 条、1 allocator call、写 +4/+8/+0xd/+0x10），slot5 0x5d8140 地址转下标（非 size getter），slot6 0x5d8160 operator[]，slot4 0x5d87e0 find/index-of。四槽直接 call 0。0xabfdc8 字面 2 命中（写 fstp 唯一），叶子函数 0x5d58e0 做 ÷60（0x7eed08=60.0），审计降级 H1 为未发现、+0xc 为 unknown-byte。主会话复算 29+12 项 PASS，语料 sha 3677ef4c/exe 73201cc0，未开整段 detail。证据 _r293/EVIDENCE_R293.md。


## R291D (2026-12-02) · 静态本体：0xabfda0 +0x28 全函数体复检仍无指针写；RTTI COL 归属链 PE 字节层不闭合

卡1120 hy4flash-free/exec 15/80 轮、卡1121 hy4flash-free/exec 17/80 轮均无 OVERTIME；卡1122 deepseek/audit 回收中。10 处基址载入的完整函数体内 [reg+0x28] 写 0；0x5d58ec 为绝对地址 fstp qword 速率换算写、非对象成员。0x806f28 起 20 字节首 dword 为 0 非标准 COL，0x8307f0 指向 DynamicVectorClass<MultiplayerGameMode> 名字串；标准 COL 0x806ef0 与 -1 槽目标无 PE 字节链接。主会话独立复算 28/28 PASS，正控/反控全过，未开整段 detail。证据 _r291/r291d/EVIDENCE_R291D.md。

## R291D 补订 (2026-12-02) · 卡1122 审计截断于 P4，主会话复算 20/20 PASS：采纳读计数订正，驳回 P6 推翻

卡1122 deepseek 19 轮 [OVERTIME 14.98 分] P5..P8 未交付。源侧 +0x28 读漏计 12（0/1/1/1/9/0），T4 硬编码 NO 作废；ctor 最大 +0x14、对象 0x18、+0x28 越界 0x10 加固 H2。审计称 0x806f28 是标准 COL，实测 sig=0/pTD 在 +0xC 驳回；标准 COL 0x806ef0 无到虚表链接。H2 不变。证据 _r291/r291d/audit_adjudication.txt。


## R291E · 第 291 轮（静态本体）

- 派卡：1124 hy4flash-free/exec 55/80 轮 call edx+4 收敛性（H2 有界六元目标集：0x5d7590 入参 edx 经栈槽 -0xb0，6 调用者虚表常量解析 6 个 slot+4 .text 目标，ff5204 全语料 187 处）；1125 hy4flash-free/exec 34/80 轮 RTTI COL 结构链（0x806f28 sig=0/+C=0x8307f0，0x10 步长六节点，三条指针边，无操作数级代码引用，INCONCLUSIVE，正控失败）。
- 主会话独立复算：exe/tsv sha 一致、6/6 slot+4 重算、187 次调用计数与唯一地址、节点字段/引用/指针边全 PASS；证据 _r291/r291e/EVIDENCE_R291E.md（76 行/CR0/反引号0）。未开整段 detail，无孤儿。
- 四件套：R14 §2.373 / 台账 §1426 / LEAD_LOCK AAE / 看板 R291E；CR 1081/337/137/0 全绿。

## R291E 审计后补订（card1126 落盘）

- 审计卡1126 result cancelled（0 轮，35.12 分，OVERTIME），但 audit.txt 于 15:16 落盘；主会话独立复算 P1..P8：P5/P7 原述撤回、P8 证据强度上调、P3 地址笔误修正。
- 订正：0x806f38 是 COL 0x806f28 的 +0x10 pCHD 字段（非独立节点），间隔 0x18/0x10×4；dword[0x806f28+0x10]=0x806f18、dword[0x806f58+0x10]=0x806f48；vtable 0x7eed20 [-1] 槽 0x7eed1c=0x806f28；pTD 0x8307f0 内联名 .?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@；结构已确证 MSVC RTTI，运行时比较静态不可判定。
- 四件套订正条目：R14 §2.374 / 台账 §1427 / LEAD_LOCK AAF / 看板本条；CR 1081/337/137/0 保持，证据 _r291/r291e/EVIDENCE_R291E.md（89 行/CR0/反引号0）。

## R291（2026-12-02）· 六 Initializer 虚表 RTTI 归属与六种游戏模式工厂闭合
- 问题与判据：承 0x5d79d0 的六元目标集，H1 为六种 MultiplayerGameMode Initializer 的同签名 Create 工厂，H2 为无关类；判据为 RTTI 链闭合、symbols.json 三重一致、六目标同构且构造函数安装对应模式虚表。H1 命中。
- RTTI 链：0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 依次属 Initializer<MultiplayerBattle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative>，pTD 0x830b40/0x830af8/0x830ab0/0x830a68/0x830a28/0x830b88。
- 工厂：六目标 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 同构 push size/new 0x7c8e17/六参/构造/ret 0x18，前五 size 0x40、末 0x344；六构造函数分别安装 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424/0x7ee27c 游戏模式对象虚表。
- 控制：虚表常量引用点 0x5d7d45..0x5d7e1c 在六个 call 0x5d7590 前 0x15；ff5204 全语料 187；0x5d8110 排除；pTD 操作数 0 次不等于运行时不用。
- 子代理：卡 1128/1129 hy4flash-free/exec 12/15 轮无 OVERTIME；主会话复算 37/37 + 6/6；证据 _r291/r291f/EVIDENCE_R291F.md；未开整段 detail，无孤儿进程。
- 未取得：六参数 C++ 类型、运行时选择逻辑、typeid/dynamic_cast 比较点。

## R291G 静态本体：+0x28 沿共享基类闭合 + 六工厂非互斥裁决
- 六构造函数体内对象基址 +0x28 写 0 条；各调用共享基类 0x5d5b60，后者 0x5d5bba mov dword ptr [esi+0x28], edx（字节 895628，PE 偏移 0x1d5bba 原始 895628e8ceea）是唯一对象写，edx 来自入口 +0x10 参数。
- 六工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 至六构造函数路由 6/6；构造函数内 H1 排除。
- 0x5d7ce0 六调用 0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36 与六虚表常量写点 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c 对齐；call 区条件跳 0、间接跳 0、跳表 0，互斥开关排除，直线顺序初始化成立。
- 正控锚点 6/6、路由 6/6、detail/TSV 120/120；反控错位 dword、错误起点 5 常量、外部窗口 0 跳表通过。
- 卡 1132 实跑 22/80 轮、卡 1133 实跑 13/80 轮，wait 相对 1 分预算下限有 OVERTIME 提示但相对 80 轮未超时。主会话复算 lead_recalc.txt，证据 _r291/r291g/EVIDENCE_R291G.md。
- 未取得：参数 C++ 类型、运行期值、0xabfd70 与 0xabfdb0 设置方、最终消费模式、typeid/dynamic_cast 点。
## R291H（2026-12-02）· 七构造路径 + 共享基类 +0x28 入口参数栈深 + 0xabfd70/0xabfdb0 自写自读
- 开局问题：工厂第 4 栈参数来源与两全局写入方；判据为工厂体内直接调用、栈深推算、全文本引用与错位地址。
- 卡面前提证伪：六工厂体内直接 call 0x5d5b60 为 0；全库 7 条全在构造体内：0x5c0df3/0x5c6173/0x5ca653/0x5cb3c3/0x5c5d03/0x5c1494/0x5c9403；第 7 构造 0x5c9403 装虚表 0x7ee5f4（RTTI 未核验）。
- +0x28 源链：0x5d5bba mov [esi+0x28],edx；0x5d5bad mov edx,[esp+0x94]；按 sub esp,0x6c + 4 保存寄存器 + 1 push 栈深推算为入口 +0x10（第 4 栈参数）；原始 7 字节 895628e8ceea1d。七构造该参数均为入口实参，无栈局部/全局/常量，C++ 类型未定。
- 全局：0xabfd70 33 引用（17 写）、0xabfdb0 29 引用（17 写或增），错位 0xabfd71/0xabfdb1 零命中；0x5d7ce0 自写 0x5d7cfd 自读 0x5d7d1a，H1 成立；订正 0xabfdb0 为标量计数（0x5d7c14 inc dword ptr），元素数组来自 0x5d5ac0 对象 +4。
- 子代理：卡 1136/1137 hy4flash-free/exec 实跑 19/18 轮交付 cardA.py/cardA.txt（438 行）与 cardB.py/cardB.txt（397 行）；主会话 lead_recalc.py 62/62 PASS。证据 _r291/r291h/EVIDENCE_R291H.md。
- 未取得：第 7 构造 RTTI 归属、第 4 参数 C++ 类型、运行期值、0xabfd70 其余写入方语义。
## R291I（2026-12-02）· 第7构造虚表 0x7ee5f4 的 RTTI 归属与工厂来源
- 开局问题：0x5c93e0 所装虚表 0x7ee5f4 是否第七 Initializer，工厂来源为何；判据为 vftable-4/COL/pTD 名串与 PE/JSON 三源一致。
- RTTI：vftable[-1]=0x8063f8，COL+0xc=0x82fce8，pTD+0xc=Megawealth@@；symbols.json 单类命中 Megawealth，bases=[Megawealth, MultiplayerGameMode]，vfunc_count=52，前7槽与 PE 逐字一致；六 Initializer 均为 Initializer 名串且 vfunc_count=2。裁决 H2：0x7ee5f4 属 Megawealth，非第七 Initializer。
- 字节订正：0x5c9403 是 call 0x5d5b60，0x5c9408 mov [esi],0x7ee5f4 才安装虚表；同虚表另在 0x5c9420/0x5c9443 安装；错位 0x7ee5f5 引用为 0。
- 工厂：三路扫描对 0x5c93e0 直接 call 为 0，六 Initializer 工厂 push 0x40×5+0x344/call 0x7c8e17/ret 0x18 同构，0x5c93e0 无同构工厂（H2）；slot0 0x5c9440 静态直接 call 为 0，运行期落点不可静态判定。
- 子代理：卡 1140/1141 hy4flash-free/exec 实跑 17/35 轮交付 cardA/B；卡 1142 deepseek/audit 超 11 分无 audit.txt，按精确 PID 终止，未交付。主会话 lead_recalc.py 30/30 PASS。证据 _r291/r291i/EVIDENCE_R291I.md。
- 未取得：调用方对象类型/new size、运行期虚调用落点、0x5c9420/0x5c9443 所属函数、第4参数 C++ 类型与运行期值。


## R291J（2026-12-02）· Megawealth 构造/析构三件套闭合 + 两处窗口越界订正
- 问题与判据：承 R291I，0x5c9420/0x5c9443 是否属构造/析构三件套。0x5c9443 在 call 0x5d5d20 + delete 标志 + ret 4 函数体、0x5c9420 写虚表后 jmp 0x5d5d20、slot0=0x5c9440 三判据字节全中，H1 成立。
- 字节：0x5c9403 call 0x5d5b60 → 0x5c9408 装 0x7ee5f4 → ret 0x18；0x5c9420 mov [ecx],0x7ee5f4 → jmp 0x5d5d20（位移实算）；0x5c9440 函数体 12 条，0x5c9461 c2 04 00 ret 4，0x5c9456 call operator delete。
- 引用闭包：slot0 JSON/PE 一致、三路直接 call 0；0x5d5d20 共 13 引用（6 jmp + 7 call）全复算；错位地址引用全 0。cardB 前五槽独立检验支持 slot0 唯一虚析构、六 Initializer 对照不重审。
- 审计订正：task 1146 deepseek 26 轮 [OVERTIME 10.42min vs 8min]，38 PASS/4 FAIL/3 UNDETERMINED；cardA 41 条函数体与 cardB slot1/2 ret 4 均为定长窗口越界，主会话 9/9 复算订正。0x5c9420 语义降级为静态推断，不写运行时事实。
- 子代理：卡 1144/1145 hy4flash-free/exec 实跑 17/16 轮，交付 cardA 313 行 8/8 自测、cardB 274 行；主会话 lead_recalc.py 26/26 PASS。证据 _r291/r291j/EVIDENCE_R291J.md。
- 未取得：调用方类型/new size、运行期虚调用落点、第4参数类型、其余 12 引用站点类族归属。

## R291K（2026-12-02）· 52 槽 census 逐字闭合 + 0x5c9420 静态不可达定性
- 问题与判据：52 槽终止符口径是否逐槽等于 JSON、0x5c9420 静态可达否；52 PE dword 全等、slot1/2 各 2 条、slot0 唯一 call 0x5d5d20、四路引用全 0 且对照 0x5d5d20=13。双 H1。
- census：52/52 逐字相等、唯一 52、错位 0x7ee5f5 全不等；slot0=12 条 ret 4、slot1/2=2、slot3=2、slot35=5；call 0x5d5d20 仅 slot0；入口重叠 0（尾部共享 ret 为别名）；slot1 定长 43 条 vs 终止符 2 条差 41；988 类 vfuncs 13204 条，50/52 VA 共享，独占 0x5c9440/0x5c9430。
- stub：0x5c9420 四路引用全 0、错位全 0；审计三通道（任意对齐 E8/E9、0F 8x、thunk 入口 dword）主会话复算亦全 0。c701f4e57e00e9 jmp 0x5d5d20 位移实算；0x5c9411 ret 0x18 后 12 nop。静态不可达不等于运行时不可达，禁止升格为运行时事实。
- 子代理：卡 1148/1149 hy4flash-free/exec 实跑 25/22 轮，交付 cardA 288/172 行 20/20、cardB 375/244 行 24/24；卡 1150 deepseek/audit 15 轮 audit.txt 163 行 12/12 PASS；主会话 lead_recalc.py 42/42 PASS，无 OVERTIME。
- 口径注记：naive_consecutive_order_overlap 9（卡/审计）vs 12（主会话 body-end 口径），vtable 槽序非地址单调，仅诊断不影响判定。
- 未取得：动态可达性须 win-main；构造 0x5c93e0 调用方/new size；0x5d5d20 其余 12 站点类族分组；次优先门禁与台账项。

## R291L（2026-12-02）· 0x5d5d20 十三站类族闭合（六对 + 一向量循环）+ 0x5c93e0 静态调用方不可恢复
- 问题与判据：13 站是否六 Initializer 加 Megawealth 成对、0x5c93e0 静态调用方与尺寸可否恢复；逐站虚表安装加形态分类、四通道零命中。结论 H0 与 H1。
- 六对：MultiplayerBattle 0x7ee184 0x5c0e16/0x5c0fe9；FreeForAll 0x7ee424 0x5c5d26/0x5c5e49；MultiplayerManBattle 0x7ee50c 0x5c6196/0x5c61a9；Megawealth 0x7ee5f4 0x5c9426/0x5c9449；MultiplayerSiege 0x7ee6fc 0x5ca676/0x5cabd9；UnholyAlliance 0x7ee814 0x5cb3e6/0x5cb549。每对 jmp stub 加标量虚析构。
- 第 13 站 0x5c179a 在函数 0x5c163f 至 0x5c17a2 向量循环，邻近 0x7ee3b0/0x7e4db8/0x7ee390 属 VectorClass 三族，call 前写 [edi+0x58],0x7ee390，非 Initializer 对。错位反控全 0。
- 0x5c93e0 四通道全零、错位全零、敏感性对照成立；函数体 20 条唯一 call 0x5d5b60、装 0x7ee5f4、ret 0x18、无分配尺寸。静态不可恢复，须 win-main，禁止升格。
- 子代理：卡 1151 task 1152 hy4 实跑 12 轮、卡 1152 task 1153 hy4 实跑 6 轮、卡 1153 task 1154 deepseek 审计卡 1154 未交付、主会话 12/12 替代；主会话 lead_recalc.py 29/29 PASS。
- 未取得：运行期对象分配点、第 4 参数 C++ 类型、0x5c179a 向量元素类型、动态条目须 win-main；次优先门禁与台账业务项。

## R291M（2026-12-02）· 第 13 站惯用法唯一性 + 三虚表 VectorClass 族归属
- 两问：0x5c179a 是否可复用 VectorClass 析构惯用法、0x7ee390/0x7ee3b0/0x7e4db8 是否同族；判据为前置安装形态加循环归属、JSON 类加 PE 槽逐字比对。结论 H0 与 H1。
- 七直接 call 中六标量虚析构用 mov [esi],IMM 紧邻安装，唯一 0x5c179a 在前 37 字节 0x5c1775 写 mov [edi+0x58],0x7ee390，位于 MPCooperative 析构循环 0x5c163f 至 0x5c17a2 出口后，无标量析构尾。错位反控 0。
- 三虚表分别属 VectorClass of PAUNodeNameType、CoopCampaignClass、H，各 7 槽 PE 全等、RTTI 一致、无目标槽命中；404 VectorClass 类、395 个 7 槽。同族虚表但不同调用点惯用法。
- 子代理：卡 1157 task 1160 hy4 实跑 31 轮 22/28（FAIL 为 H0 自检否证）、卡 1158 task 1161 hy4 实跑 8 轮 32/32、卡 1159 task 1162 deepseek/audit 130 行 8 PASS/3 FAIL；审计 FAIL 经主会话复算成立并订正，主会话 48/48 PASS。
- 未取得：运行期对象分配点、容器来源与元素数量、三虚表运行期实例、0x5c93e0 动态落点须 win-main；次优先门禁与台账业务项。

## R291N（2026-12-02）· 0x5d5d20 七站点类族映射 + 共享析构尾代码定性
- 两问：七直接 call 是否七函数七虚表七类一一对应、0x5d5d20 是否隐藏虚槽或共享尾代码；判据为 ret 边界安装加三通道零命中。结论 H1 与 H0。
- 七站点 0x5c0fe9/0x5c5e49/0x5c61a9/0x5c9449/0x5cabd9/0x5cb549/0x5c179a 分别映射六个 MultiplayerGameMode 派生类与 VectorClass of CoopCampaignClass，七函数七虚表七类全异每类一 call；另六 jmp。反控八错位全 0。
- 13204 vfunc、954 PE 虚表槽、七类三层 RTTI 基类链均无 005D5D20；函数体 55 指令、3 间接 call、首装 0x7eed60 后遍历元素调虚析构，为共享尾代码。0x7eed60 措辞纠正为 vtable_va 一项而非 vfunc。
- 子代理：卡 task 1161 hy4 实跑 6 轮 24/24 H1、task 1162 hy4 实跑 11 轮 22/22 H0、task 1163 deepseek 审计 13.28 分 OVERTIME 11 PASS/1 FAIL；唯一 FAIL cardB.py 反引号已备份修复。主会话 22/22 PASS。
- 未取得：运行期对象分配点、工厂链、VectorClass 元素实例、六 jmp stub 上下文须 win-main；次优先门禁与台账业务项。

## R291O（2026-12-02）· 共享析构尾字段归属 + 三安装路径
- 两问：0x5d5d20 遍历何对象集合、三处 0x7eed60 安装是否同链；判据为字段字节、虚表 JSON/PE、函数边界与安装后签名。
- 字段：+0xc/+0x18 为 vector-like 指针数组与计数，逐元素调 slot0；+8 子对象调 slot3 后重装 0x7eee54=VectorClass<MultiplayerTeam *>；+0x38 属 CCINIClass，0x7e1af4 JSON 精确命名，安装 0x5d5c23/0x5d6826。
- 三路径：0x7eed60 安装 0x5d5be1/0x5d5d29/0x5d7f26，三函数签名两两不同；0x5d5d20 13 引用 7 call/6 jmp；共享上游静态不可判。
- 订正：cardA C5/+8 计数与 cardB 0x7edf60 负控误报经审计与主会话复算订正；cardA.py 反引号已备份修复。卡 task 1165/1166/1167 实跑 14/25/28 轮，两执行卡与审计卡均 OVERTIME；主会话 42/42 PASS。证据 _r291/r291o/EVIDENCE_R291O.md。
- 未取得：元素类型/运行期实例、分配点/new size、动态落点须 win-main；次优先门禁与台账业务项。
## R291P（2026-12-02）· CCINIClass +0x38 两路径 + +8 VectorClass 字段实证
- 两问：+0x38 两安装是否同路径、+8 子对象 slot3 落点能否静态固定；判据为函数边界/入口引用/调用目标/字段写序列与 vtable 构造安装/调用重装先后。
- 两路径：0x5d5c23 属 0x5d5b60..0x5d5d1d 构造路径（7 入口/17 调用），0x5d6826 属 0x5d67b0..0x5d688d 条件惰性路径（2 入口/8 调用）；0x7c8e17 有 2832 条 call。
- +8：构造装 0x7eee34 slot3=0x5d80b0，0x5d5d56 间接 slot3 调用早于 0x5d5d89 重装 0x7eee54 slot3=0x5d83e0，落点动态不可固定；0x7eee54 store 4 处，0x5c0e50/0x5d7f20 直接分支 0。
- 订正：审计 D1 动态落点断言与 L1 最近 ret 0x5d67a2 经主会话复算成立并订正；task 1169/1170 hy4flash-free 实跑 51/31 轮、task 1171 deepseek 实跑 43 轮均 OVERTIME；主会话 37/37 PASS。证据 _r291/r291p/EVIDENCE_R291P.md。
- 未取得：运行期分配点、new size、对象实例、动态落点须 win-main；次优先门禁与台账业务项。


## R292P（2026-12-02）· +0x38 写站点订正 + 0x7c8e17 分配器包装与 cdecl 实参清理
- 两问：+0x38 两 vptr 安装之外写站点与惰性判空上游、0x7c8e17 边界与实参约定能否静态分 cdecl/stdcall。判据为区间内 [reg+0x38] 存储、call/jmp 双证、最近 ret、callee ret 形态与调用点栈调整。
- 订正：0x5d5c23/0x5d6826 是 mov [reg],0x7e1af4 vptr slot0 安装非 +0x38 存储；真 +0x38 写四站点 0x5d5bde/0x5d5c32/0x5d681d/0x5d6839。构造 7 调用方、惰性 2 调用方双证；惰性门控 0x5d67b7 xor ebx,ebx → 0x5d67bd cmp [edi+0x38],ebx → 0x5d67c0 jne 0x5d6885。
- 0x7c8e17 六指令 6a01ff742408e8200600005959c3 转调 0x7c9442（堆分配包装含 0x7c946e/0x7d06e8）；两调用点 callee 裸 ret + caller add esp,4 ⇒ 单次实参 cdecl caller-clean；完整栈平衡静态不可闭合。push 0x58 后 6 内 call 共 11 对含 0x5d67c9；0x7c8e18/0x7e1af5 错址 0。
- 子代理：task 1173/1174 hy4flash-free 实跑 15/11 轮无 OVERTIME，task 1175 deepseek 实跑 23 轮 OVERTIME 8 CONFIRMED/2 PARTIAL/0 REFUTED。审计两条 PARTIAL 与 cardB E5 imm32 误报 0 经主会话复算成立并订正（cardB 重跑 32/32 PASS）。主会话 72 项全 PASS。开局看板 262 行先归档 R289/R290 两段至 BOARD_ARCHIVE，降至 228 行，CR 0/2952 保持。证据 _r292/r292p/EVIDENCE_R292P.md。
- 未取得：0x58 运行期值/分配地址/源码类名须 win-main；次优先门禁 C16b unpinned 10 节重钉（check_disc exit 1 历史欠账）、C11/C7；台账 F24/F29/F23/F35。

## R293P（2026-12-02）· 0x7c8e17 调用点形态全表 + 0x7c9442 分配链边界
- 两问：2832 调用点静态实参形态与分配链边界；判据为 TSV/PE 双证、8 指令窗口与最近 ret。
- 精确 call 双证 2832；imm8=1062/imm32=544/register=1143/none=83；11 push 0x58 全恢复但紧邻仅 10，0x48be97 隔 mov；0x5d5bd9 距 call 9 条指令，全表 6a58=12。
- 四边界 0x7c8e24/0x7c946d/0x7c94bb/0x7d06ff；0x7c946a 非边界；0x7c9442 拒绝 0xffffffe1..0xffffffff，eax 零且 flag 非零才回退 0x7d06e8。
- 子代理 1177/1178 实跑 20/14 轮无 OVERTIME，1179 审计失败 OVERTIME，1180 重派 38 轮成功标 OVERTIME；审计 14 CONFIRMED/3 PARTIAL/0 REFUTED；主会话 44+13 PASS/0 FAIL。
- 未取得：其余 2821 调用点语义、运行期 size/分配地址/间接落点须 win-main；门禁 C16b unpinned 11 节、C11/C7；台账 F24/F29/F23/F35。
## R293Q（2026-12-02）· CCINIClass +0x38 字段身份与 0x7eed20 RTTI 链
- 两问：+0x38 是否第二 vptr、0x7eed20 属何 RTTI 类；判据为逐指令 field census、store 源、析构虚调用、COL/TD/name 与 symbols 精确匹配。
- +0x38 四处 store 全为寄存器源（0x5d5bde/0x5d681d 存 0，0x5d5c32/0x5d6839 存指针），slot0 安装 0x7eed60 与 0x7e1af4；析构 0x5d5d59/0x5d5d60/0x5d5d64 经 pointee 首 dword 虚调用，排除第二 vptr install。
- 0x7eed20 七槽逐项匹配 ?$DynamicVectorClass@PAVMultiplayerGameMode@@；COL 0x806f28、TD 0x8307f0；第 8 dword 0x806f58 属相邻 0x7eed40 基类 vtable；0x5d8713 是唯一 0x7eed20→[esi] 安装，0x5d6839=897738 否定调度卡原假设。
- 子代理 1182/1183 hy4flash-free 28/50 轮（1183 OVERTIME）40/46 PASS；1184 deepseek 28 轮 OVERTIME，14 CONFIRMED/2 PARTIAL/0 REFUTED，两 PARTIAL 为提问侧错前提；主会话 56 PASS/0 FAIL。
- 未取得：运行期值/动态类型/全局 +0x38 调用归属须 win-main；门禁 C16b 未钉 12 节仍 exit 1；台账 F24/F29/F23/F35。证据 _r293/r293q/EVIDENCE_R293Q.md。


## R293R（2026-12-02）· 0x7eed20 构造链 + +0x38 pointee 虚调用
- 两问：0x5d8713 构造链边界/调用方/分配族；+0x38 pointee 虚调用能否静态锁定 RTTI。判据为最近 ret、TSV+E8 双证、call 窗口、逐字节数据流与 slot0 对比。
- 入口 0x5d86d0、首 ret 0x5d872a、27 指令；0x5d86eb/0x5d8713 同函数。唯一调用方 0x5d7d08；分配 shl eax,2/push eax/call 0x7c8e17。symbols 007EED20/007EED40 两类七槽。
- 析构 8b4e38/3bcb/7406/8b11/6a01/ff12→0x5d5d66；元素循环同形态。RTTI 两候选 slot0 不同，静态不可择一；TSV +0x38 操作数 1242，严格 vptr 形态四处。
- 子代理 1186 16 轮无 OVERTIME 35 PASS，1187 25 轮 OVERTIME 42 PASS；审计 1188 13 CONFIRMED/3 PARTIAL/0 REFUTED（提问侧措辞），主会话 48+12 PASS/0 FAIL。
- 未取得：运行期地址/动态类型须 win-main；门禁 C16b 重钉 376..389，台账 F24/F29/F23/F35。证据 _r293/r293r/EVIDENCE_R293R.md。

## R293S（2026-12-02）· 三处 +0x38 vptr 站点与类归属
- 两问：0x490556/0x5d7f56/0x5f1966 的函数边界/seed/调用方；pointee 能否静态锁 RTTI。判据为 ret+nop、TSV+E8 双证、vtable_va 立即数存储。
- 四处严格形态含参考 0x5d5d59 均为 8b4e38 开头；入口 0x490490/0x5d7f20/0x5f1960/0x5d5d20，指令数 630/60/37/55。seed 均为入口 this。
- 仅 0x5d7f20/0x5d5d20 安装 007EED60 MultiplayerGameMode 与 007EEE54 VectorClass<MultiplayerTeam>；后者写 this+8 子对象，不绑定 +0x38 宿主。调用方双证 3/0/6/7。
- 子代理 1190/1191 实跑 45/41 轮无 OVERTIME 23/30 PASS；审计 1192 实跑 33 轮 OVERTIME 120 PASS C1..C7 CONFIRMED；主会话 66 PASS/0 FAIL，AF2 计数修正 158/57/4。
- 未取得：运行期实例/动态类型须 win-main；门禁 C16b 重钉 376..390，台账 F24/F29/F23/F35。证据 _r293/r293s/EVIDENCE_R293S.md。

## R293T（2026-12-02）· 0x490490 清理序列全展开 + 调用方回溯定名 ConvertClass + 四处 +0x38 判空同义
- 两问：0x4904a6..0x4908c8 是否循环；四处 vptr 形态比较 opcode 差异是否同义。判据为向后跳转/字段步进/间接调用位移与比较寄存器溯源。
- 0x490490 入口 0x490490/首 ret 0x490b8a/630；窗口 0 向后跳转、字段 4 字节步进、56 个 ff10/ff12 disp0 间接调用、0x490563 写回清零 ⇒ 编译期全展开清理。
- 调用方回溯补出类身份：0x49040a/0x4911df/0x49121a 双证，两薄壳装 0x7e5358=ConvertClass（虚函 0x491210）；全语料 3 处 vptr 安装。四处 +0x38 形态均为成员判空（零寄存器 xor edi/ebx 溯源）。
- 统计口径：Card B 口径 3bcf×3/85c9×16/3bcb×4；主会话含 SIB 口径 85c9×25（口径差异）。task 1194/1195 hy4flash-free 14/40 轮 33/58 PASS 无 OVERTIME；审计 1196 未交付产物（如实记录）；主会话 39 PASS/0 FAIL。
- 未取得：运行期实例/动态类型/间接落点须 win-main；门禁 check_disc exit 0，台账 F24/F29/F23/F35。证据 _r293/r293t/EVIDENCE_R293T.md。


## R293U（2026-12-02）· ConvertClass 56 清理槽全表 + 索引式 +0x38 语义 + strict_sib 审计订正

- 本轮追问：0x490490 的 56 个 ff10/ff12 调用各自来自哪些 this 字段、能否落到具体类；0x59e2ea 的 [ecx+edx+0x38] 与 0x59e2f2 的 [eax+0x38] 是否同义。
- Card A：56 调用 ff10 28 / ff12 28，严格同构 mov ecx,[esi+disp] -> cmp ecx,edi -> je -> mov eax|edx,[ecx] -> push 1 -> call [reg] -> mov [esi+disp],edi；56 disp 互异，0x0c..0xe8 步长 4，含 0x38、不含 0x178。0x48e740 构造零写这些槽，0x48e93b 装 0x7e5358=ConvertClass，0x48e955 push 0x100 -> 0x48e95f +0x178；56 槽归 ConvertClass 成员对象家族，pointee 类静态不可判。
- Card B：0x59e2ea 8b4c1138 base=ecx（0x59e2e5 shl ecx,4）、index=edx（0x59e2c2 [0xabed10]）、scale1/disp0x38，cmp ecx,esi 中 esi=[ebx+0x308] 非零源；0x59e2f2 为独立标量 [eax+0x38]，cmp ecx,edi 且 edi=xor edi,edi，才是严格判空。两链无 ff /2，窗口唯一直接 call 0x59e30f -> 0x578290。索引式数组语义静态不可判。
- 子代理：1198/1199 hy4flash-free/exec 31/33 轮，42/55 PASS，1199 OVERTIME；1200 deepseek/audit 27 轮 OVERTIME，总体 FAIL：strict_sib=13 不符其自身严格定义，正确同寄存器+零源口径为 9；另测得构造字段 95 个不同位移（含 [esi] vptr 则 96），Card A 的 96 属混合口径。
- 主会话 lead_recalc 57 PASS/0 FAIL：复现 Card B 口径 strict_sib=13、审计修正口径 9、sib 候选 30、标量 8b4e38 77、严格标量 16；check_disc exit 0；无孤儿进程。证据 _r293/r293u/EVIDENCE_R293U.md。
## R294A (2026-12-02 22:35)

- 静态本体主攻：0x48e740 清零 88 槽，0x490490 清理 56 槽为前缀；三调用方两类；task 1202 hy4flash-free/exec 申请80实跑35轮 403 PASS/0 FAIL；task 1203 deepseek/audit 产物 audit.txt 在声明2 NameError 中断，主会话 final_recalc.py 14 PASS/0 FAIL 全量复算；88槽修正来自审计声明1并已复算。证据 _r294/r294a/EVIDENCE_R294A.md。
## R295 (2026-12-02)

- 静态本体主攻：0x556520 证伪构造器说（ret 4/零调用者/标量删除析构器），真构造器 0x555da0 三调用者，构造顺序与析构镜像；0x5f1960 +0x38 拥有指针 6 调用者无本地播种、14 处立即数写其中 6 处 vtable；0x59e2ea 步长 0x50、0x59e2f2 哨兵槽，否认同布局族。task 1205/1206 hy4flash-free/exec，task 1207 deepseek/audit 实跑44轮 OVERTIME；lead_recalc 34 PASS/0 FAIL，audit_recalc 21 PASS/0 FAIL。证据 _r295/EVIDENCE_R295.md。
## R293F (2026-12-02)

- 静态本体主攻：0x5f1960 [esi+0x38] 虚拟清理与 6 处 VectorClass RTTI 宿主排除，pointee 静态未决；构造/析构非字节镜像仅共享 vptr；真构造器调用点订正。task 1209/1210 hy4flash-free/exec，1211 deepseek/audit；lead_recalc 38 PASS/0 FAIL。证据 _r293/r293f/EVIDENCE_R293F.md。
## R293V (2026-12-02)

- 静态本体主攻：全局 [0xabed10] 拥有指针与 dim^2*0x50 分配链定案；0x5f1960 调用者宿主类属 NullModemClass/ConnManClass 排除 ConvertClass 路径，pointee 静态未决。free 卡 1213/1214（16/35 轮），审计 1215（37 轮 OVERTIME，78 PASS，6 CONFIRMED/1 PARTIAL），主会话复算 37 PASS/0 FAIL；入口订正 0x5f0180。证据 _r293/r293v/EVIDENCE_R293V.md。
## R293W (2026-12-03)

- 静态本体主攻：0x58bdc0 定为无 vptr 的 0x50 槽部分初始化器（28 条、ret c3、+0x38 清零、+0x4a=1、偏移并集 65），0x59d510 真边界订正为 0x59e62f（1077 条，+0x38 对象访存 14 处），+0x38 哨兵替换与网格槽读分离。free 卡 1217/1218 实跑 66/26 轮（1217 OVERTIME），审计 1219/1220 实跑 38/26 轮（1219 OVERTIME），主会话复算 57 PASS/0 FAIL；证据 _r293/r293w/EVIDENCE_R293W.md。

## R293X（2026-12-03）· 0x58bdc0 口径订正（72字节/25写指令）+ 0x59e533 后段 +0x38 四网格槽二弹出对象分离

- 静态本体主攻：0x58bdc0 最终 25 写指令/72 字节覆盖/缺口 8 字节（0x04..0x07、0x4c..0x4f），前一 ret 订正 0x58bda3（0x58bdbf 为 nop），4 E8 调用者无 jmp/指针落点；0x585d4e 函数缺口写 0，0x585d83 +0x4a 经 0x58c2c0 写网格槽非构造对象。0x59e533..0x59e62f 70 条，6 处 +0x38 中 4 处 ECX 基 [0xabed10]+idx*0x50、2 处 EAX 基 0x578290 环形头弹出；0x59e2f2 订正为 8b4838。
- 子代理：free 卡 1222/1223 申请80实跑16/36轮无 OVERTIME；deepseek 审计 1224 申请50实跑29轮 OVERTIME，36 PASS/1 FAIL，4 CONFIRMED/3 PARTIAL/0 REFUTED；主会话 lead_recalc 37 PASS/0 FAIL、audit_recalc 21 PASS/0 FAIL，独立确认三处订正。
- 四件套：R14_COMMON 2.398、台账 §1451、LEAD_LOCK XX、看板 R293X；CR 1081/337/137/0，看板 '+str(lines(files['BOARD'])+board.count('
'))+' 行，归档 CR 2952（开轮已归档最老 2 段）。
- 未取得：动态类型/运行期值须 win-main；门禁 C20/C7/C11、F23/F35 次优先。证据 _r293/r293x/EVIDENCE_R293X.md。

## R293Y（2026-12-03）· 0x58bdc0 缺口四簇全未补齐·门禁 C11 现态

- 静态本体主攻：0x58bdc0 缺口 +0x04..0x07 与 +0x4c..0x4f 在余下三个 E8 调用簇 0x578ea7/0x57a109/0x5856ff 写计数均为 0，对象来自 0x7c8e17 堆分配，0x58c2c0 网格槽返回值在调用点后与构造对象分离；全 TSV disp4 6858/disp4c 923 归因网格槽写 0，缺口类型静态不可判。窗口 0x59e533..0x59e62f 网格槽仅 +0x38/+0x4b、弹出对象 +0x24/+0x38/+0x11a/+0x11b，无别名。
- 子代理：1226/1227/1228 hy4flash-free/exec 申请80实跑28/25/13轮无 OVERTIME；1229 deepseek/audit 申请50实跑23轮 OVERTIME，6 CONFIRMED/0 REFUTED，报 D1-D5 非阻断精度缺陷；主会话 lead_recalc 28 PASS/0 FAIL、audit_recalc 27 PASS/0 FAIL。
- 门禁现态：check_disc exit 1，唯一 FAIL C16b（unpinned 8>2），C11 12 id claims-none/R128-R129 可失败；R137『5 FAIL』与 COMPACT_STATE 旧 exit 0 均过期。
- 四件套：R14_COMMON 2.399、台账 §1452、LEAD_LOCK SS、看板 R293Y；CR 1081/337/137/0，看板 244 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：缺口运行期值、0x578290 返回对象动态类型、[0xabed10] 别名须 win-main；F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293y/EVIDENCE_R293Y.md。


## R293Z（2026-12-03）· 0x58bdc0 前置分配 dim²×0x50 不清零·C20 非 realpath/inode

- 静态本体主攻：四个 0x7c8e17 分配点尺寸 = 0x50×dim²（dim 全局 0x89c2dc 运行期值），网格数组整体分配、每槽 0x50；分配至构造间缺口 +0x04..0x07/0x4c..0x4f 覆盖写 0；HeapAlloc dwFlags=0 运行时不清零。0x7c8e17 子串 2833 = call 2832 + 入口行 1。
- 门禁：C20 零 realpath/inode/os.stat，仅 normpath 三方字面量比对，升版顺序绕过为脚本自登记盲区（1409..1415），链接 inode 变化不可见；R128/R129 为 claims-none 两道可失败口子，可自然触发。现态 exit 1 唯一 FAIL C16b，真差集 391..399 共 9 个（FAIL 文本 8 个为 repr 截断）。
- 子代理：1231 hy4free 实跑 59 轮 OVERTIME 自检 52/0；1232 失败 61 轮 error_max_turns，退避重试 1233 实跑 27 轮无 OVERTIME 16/0；1234 deepseek 审计实跑 35 轮 OVERTIME，8 CONFIRMED/1 PARTIAL/0 REFUTED；主会话 lead_recalc 30 PASS/0 FAIL、audit_recalc 20 PASS/0 FAIL。
- 四件套：R14_COMMON 2.400、台账 §1453、LEAD_LOCK TT、看板 R293Z；CR 1081/337/137/0，看板 <=300 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：dim 运行期值、缺口实际堆内容、[0xabed10] 别名须 win-main；C16b 重钉与六节号空缺口径、F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293z/EVIDENCE_R293Z.md。
## R293AA (2026-12-03) · dim 全局 0x89c2dc 写入来源闭合 + insn.tsv 失步订正

- 静态本体主攻：写指令全表唯一 0x42ac60 a3dcc28900 mov [0x89c2dc],eax；函数入口 0x42ac00，eax 取 [esp+0xc]，dim=[obj+0xc]+[obj+8]+1；排除 H1 硬编码与 H3 多处写、支持 H2 运行期对象字段（字段名须 win-main）。同函数 0x7c8e17 四处调用 0x42ac70/79/82/8b（0x42ac75 是 push edi 非 call），返回存 esi+0x1c/0x18/0x24/0x20，四个 4×dim² 独立数组、无写循环；与 R293Z 80×dim² 槽数组两套体系。
- 引用地面真值：写 1、mov 64（1 写+63 读）、imul 163、add 幻影 0；裸字节 dc c2 89 00 出现 227 次=227 条指令各 1 次、全在 .text、数据段 0。审计发现 insn.tsv 在 VA 0x5a0fff 解码失步（一条 imul eax,[0x89c2dc] 错分为 0f/af scasd/05dcc28900 add 三行伪指令，TSV 共 138 行点开头伪指令），主会话逐命中归属解码 audit_recalc.py 12 PASS/0 FAIL 确认，取代 lead_recalc.py 依赖 TSV 的 162/226 口径。
- 门禁现态复测：exit 1 唯一 FAIL C16b，unpinned 10 个 ids 391..398（上轮记 9 个已过期）。
- 子代理：free 卡 1236 实跑 27 轮、1237 实跑 21 轮均无 OVERTIME；deepseek 审计 1238 申请 50 实跑 24 轮 OVERTIME 13.33' vs 8.0'，6 CONFIRMED/2 PARTIAL；主会话 lead_recalc 19 PASS/0 FAIL、audit_recalc 12 PASS/0 FAIL。
- 四件套：R14_COMMON 2.401、台账 §1454、LEAD_LOCK UU、看板 R293AA；CR 1081/337/137/0，看板 <=300 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：dim 运行期数值、[obj+8]/[obj+0xc] 字段名、四个 4×dim² 数组运行期内容须 win-main；C16b 重钉与六节号空缺口径、F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293aa/EVIDENCE_R293AA.md。


## R293AB（2026-12-03）· 静态本体：0x58xxxx TSV 失步局部化与 0x42ac00 两直接调用者闭环
- 问题一：0x58xxxx dim 网格簇是否有大面积 TSV 解码失步影响 dim 引用计数。判据为分块 Capstone 地面真值与 TSV 同区间逐地址比对。结果：点开头伪指令 3 条，0x89c2dc 引用 66/66 无差；地面真指令总数因边界口径不稳不固化。
- 问题二：0x42ac00 调用者如何传参、+8/+0xc 写入来源。两 E8 rel32 调用者 0x5671a5/0x6851a7 确认；参数对象源链一处静态未决一处含全局指针，字段名须 win-main。
- 主会话 lead_recalc 14 PASS/0 FAIL；卡 1240/1241 产物已落盘，深审 1242 无产物按取消处理，实际轮次未回收。门禁 exit 1 唯一 FAIL C16b，unpinned ids 391..398。
- 四件套 2.402/§1455/VV/R293AB；证据 _r293/r293ab/EVIDENCE_R293AB.md。
## R293AC（2026-12-03）· 静态本体：0x42ac00 双调用者源链闭合与 dim 引用 66 口径订正
- 问题一：0x42ac00 两个直接调用者的 this 与栈参数静态源链。结果：this 均为 .data 常量 0x87e8b8；栈参数分别 0x56719f push ecx（来自 0x567196 lea ecx,[esi+0xec]）与 0x685197 push 0x87f8d4；call 前 esp 偏移 -20/-8。
- 问题二：0x58xxxx dim 引用 64 与 66 的差异成因。结果：0x58bda3 ret 后 0x58bda4 跳转表首字节 8c 使普通线性扫描中止，skipdata=True 与 TSV 均 66，差集地址 0x58be20/0x58bead 单点解码均为真实 mov eax,[0x89c2dc]。
- 主会话 lead_recalc 19 PASS/0 FAIL、两卡一致性 14 PASS/0 FAIL、审计纠正复算 13 PASS/0 FAIL；卡 1244 实跑 10 轮、1245 实跑 28 轮 OVERTIME、审计 1246 实跑 16 轮 OVERTIME。门禁 exit 1 唯一 FAIL C16b（391..398）。
- 四件套 2.403/§1456/WW/R293AC；证据 _r293/r293ac/EVIDENCE_R293AC.md。

## R293AD（2026-12-03）· 静态本体：0x87e8b8 仅 this 装载无初始化写；0x87f8d4 同函数清零；上层对象源链静态未决；C16b 重钉门禁 exit 0
- 问题一：0x87e8b8/0x87f8d4 静态初始化链。结果：87e8b8 引用 28 全为 mov ecx,imm、无写；87f8d4 引用 2（push 与 0x68554f 同函数清零），均在 .data 零填充区。
- 问题二：0x567110 上层对象源链。结果：ecx ← ebx ← caller-provided 入口 ecx，[esi+0xec] 身份静态未决；上层 +0xec 写 2、+8 写 0、+0xc 写 4；13×90 nop 订正 prologue 0x565c10。
- 主会话 lead_recalc 29 PASS/1 期望值笔误、audit_recalc 26 PASS/0 FAIL；卡 1248 实跑 2 轮、1249 实跑 11 轮、审计 1250 实跑 16 轮均无 OVERTIME；卡面 0x567196 字节期望笔误订正为 8d8eec000000。
- C16_FLOORS 378→391 项重钉（ids 391..403），norm sha db5ea861，check_disc.py exit 0；四件套 2.404/§1457/XX/R293AD。证据 _r293/r293ad/EVIDENCE_R293AD.md。

## R293AE（2026-12-03）
- 静态本体：0x87e8b8 28 处 this 装载聚类订正为 0x42d170 18/0x42c1c0 4/0x42ac00 2/0x42c900 2/0x42a6d0 1/jmp 0x42a900 1；0x42d170 两处 ff /2，0x685120 唯一调用者 0x67e685 且 eax 静态为 0。free 卡 1252/1253 实跑 4/10 轮、审计 1254 实跑 18 轮无 OVERTIME，主会话 20 PASS。证据 _r293/r293ae/EVIDENCE_R293AE.md。
## R293AF · 静态本体 + 跨家族审计

- 主攻：0x42d170 两处 ff /2 前置对象：0x42d18e 的 esi=this+0x74 3 元素步长 0x18 数组，0x42d204 的 edx=[edi]，edi 来自 caller 栈出参 [esp+0x24]（0x583180 两次调用）。审计订正：0x42d1d2/0x42d1e9 读 caller 栈出参首 dword，非返回对象；0x42c1c0/0x42a624 [ecx+0x4c] 三数组步长为 4，0x18 属 0x42d182 另一循环。0x87f810 引用 2 处、0x87e8b8 的 28 条 mov ecx,imm 无写链。
- 子代理：free 1256/1257 实跑 6/5 轮无 OVERTIME，审计 1258 实跑 36 轮 OVERTIME（14.93' vs 8'）；C2/C5 CONFIRMED，C3/C4 两处实质订正由主会话复算采纳。lead_recalc 84 PASS/0 FAIL。四件套 CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293af/EVIDENCE_R293AF.md。

## R293AG · 静态本体 + 跨家族审计

- 主攻：0x42d170 循环 3×0x18 数组 [this+0x74] 元素仅首 dword 作虚调用分派；审计 M1 订正 18 caller 最近 ecx 写者全为 mov ecx,0x87e8b8（imm=18，非 14/4），this 恒 0x87e8b8，元素首址 0x87e92c/944/95c 字面引用 0。0x87f7e8 写链 1 处 0x40d1b2→0x7e1964（与 0x87e8b8 不同对象）。0x87f810 两读无写、0x42a624 无 E8/E9 入口仅 0x42a611 js，三数组步长 4 宽 4。
- 子代理：free 1260/1261 实跑 16/9 轮（1260 OVERTIME 12.83'），审计 1262 实跑 44 轮 OVERTIME 15.63'，C3/C9 PARTIAL 的 M1-M4 由主会话复算采纳。lead_recalc 83+12+10 PASS/0 FAIL。四件套 2.407/§1460/AAA/R293AG，看板行数 <=300，归档 CR=2952。证据 _r293/r293ag/EVIDENCE_R293AG.md。

## R293AH · 静态本体：0x7e1964 虚表 16 项闭合 + 0x42d204 的 0x84 不可直接归因

- 主攻：0x7e1964 16 项目标全落 .text，raw/TSV 双路闭合；imm32 64197e00 共 4 处，0x40d1b2 写全局 0x87f7e8，另 3 处为构造写 this 首字段并同写 0x7e195c，证明可复用类 vptr。E8 到目标共 163、E9 0；6 处 ff51 候选最近 ecx 写者全为 mov ecx,[reg]，严格 vptr 分派 0。0x583180 出参写静态不可闭合；0x84 超出 16 项表 disp 0..0x3c。
- 子代理：free 1264/1265 申请80实跑10/14轮（1264 OVERTIME 8.37' vs 8.0'）；审计 1266 申请50轮本轮预算内未交付，结论一律以主会话复算为准。主会话 lead_recalc 116 PASS/0 FAIL，订正 E8 rel32 小端回算误报全 0 为实测 163。
- 写入：四件套 2.408/§1461/ABB/R293AH，看板归档最早两段；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0/2952。证据 _r293/r293ah/EVIDENCE_R293AH.md。

## R293AI · 静态本体：0x7e195c 32 项表与 0x7e1964 共享前 16 虚函数

- 主攻：raw 0x3e195c 起 128 字节解 32 dword，31 项落 .text、slot1 0x7fab38 落 .rdata；slot2..17 与 0x7e1964 16 项全等，slot18..31 扩 14 槽。imm32 5c197e00 共 4 处写、64197e00 共 4 处写，[0x884d00] 引用仅 1 无装载、第二 vptr 分派链 0。初始踏勘首 dword 0x7fa9b8 与算术 0x5518/0x84 错均被两卡独立订正。
- 子代理：free 1268/1269 申请80实跑14/5轮无 OVERTIME；审计 1270 申请50实跑28轮 OVERTIME 8.03 vs 8.0，C2/C3/C4/C5/C6/C7/C8 CONFIRMED，C1/C9/C10 PARTIAL 为子代理报告文字瑕疵经主会话复算。主会话 lead_recalc 100 PASS/0 FAIL + 审计清单 12/13 PASS（自算窗口错重算订正）。
- 写入：四件套 2.409/§1462/ABC/R293AI，wx 备份+sha/CR 断言，CR 1081/337/137/0/2952。证据 _r293/r293ai/EVIDENCE_R293AI.md。

