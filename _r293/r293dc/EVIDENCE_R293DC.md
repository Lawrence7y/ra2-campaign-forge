# R293DC 静态本体证据 — MultiplayerGameMode Initializer 七个虚表与函数体

## 0 开局问题与判据

承接多轮对 0xabfda0 / 0x7eed20 容器族的取证，本轮换到尚未触碰的具体目标：symbols.json 声明的七个 MultiplayerGameMode Initializer 虚表（一个基类 + 六个具体游戏模式子类），每个两槽。

Q1：七个 vtable_va 及其两个 vfunc 槽在 PE 原始字节中是否真实存在、且两两不同？H1 要求 dword[vt]=decl[0]、dword[vt+4]=decl[1]、dword[vt-4]=col_va，且七个 vt 与槽对均唯一；H2 要求有别名或共享；H3 要求 PE 与符号不符。区分观察是 pefile 直读各 vt 前两句与 RTTI COL。

Q2：六个子类的 12 个 vfunc 入口是 12 个独立函数体，还是共享实现仅嵌入常量不同？H1 要求 12 个入口地址两两不同且规范化体两两不同；H2 要求存在分组共享；H3 混合。区分观察是「首 ret 定界」函数体的归一化哈希，以及构造期写入的 vptr 立即数。

## 1 子代理交付

- task 1364，hy4flash-free/exec，卡 r293dc_a_init_vtables.md，申请 80 轮，实跑 9 轮 / 3.48 分，无 OVERTIME。产物 _r293/r293dc_cardA/cardA.py（13109 字节）与 cardA.txt（164 行）。结论 H1：七虚表字节-backed 且两两不同，RTTI 名逐类匹配。注：任务卡的 card 路径被工具渲染为双重 _cards，但实际执行与产物正常。
- task 1365，hy4flash-free/exec，卡 r293dc_b_init_vfunc_bodies.md，申请 80 轮，实跑 11 轮 / 1.87 分，无 OVERTIME。产物 _r293/r293dc_cardB/cardB.py（11224 字节）与 cardB.txt（403 行）。结论 H1：12 个入口地址不同、各得一规范化哈希。其归一化正则仅匹配恰好 8 位十六进制（0xNNNNNNNN），而本语料操作数为 6 位（0x7c8b3d 等），故保留类特异常量，得 12 组。
- task 1366，deepseek/audit，卡 r293dc_c_audit.md，50 轮上限，实跑 12 轮 / 5.15 分，无 OVERTIME，A1–A7 全 PASS。R1 主动报告一处语义风险：七个 slot0 构造体第五句均为 mov [esi],0x7eee74（基类 vptr），非各自虚表；并明确指出 12 组结论依赖严格 8 位掩码规则。按规则 D，审计结论一律由主会话独立复算后采纳。

## 2 主会话独立复算

脚本 _r293/r293dc/lead_recalc.py，88/88 PASS，0 FAIL。语料 _r281_lead/insn.tsv sha256 前缀 3677ef4c1fca8792、1392706 行；gamemd.exe sha256 前缀 73201cc021497c95；14 个入口 PE 前 16 字节与 TSV 逐字节一致；未对整段 .text 开 detail=True。

Q1 复算（七虚表，全部字节-backed、两两不同）：

| 类 | vt | slot0 | slot1 | COL(vt-4) | td(COL+12) | 内联 RTTI 名 @td+8 |
|---|---|---|---|---|---|---|
| InitializerBase | 0x7eee74 | 0x5d7fd0 | 0x4c9150 | 0x807068 | 0x8309c0 | .?AVInitializerBase@MultiplayerGameMode@@ |
| FreeForAll | 0x7eee8c | 0x5d8070 | 0x5d8270 | 0x8070b8 | 0x830a28 | .?AV?$Initializer@VFreeForAll@@@MultiplayerGameMode@@ |
| MPCooperative | 0x7eee80 | 0x5d8090 | 0x5d82b0 | 0x807248 | 0x830b88 | .?AV?$Initializer@VMPCooperative@@@MultiplayerGameMode@@ |
| MultiplayerBattle | 0x7eeebc | 0x5d7ff0 | 0x5d8170 | 0x8071f8 | 0x830b40 | .?AV?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode@@ |
| MultiplayerManBattle | 0x7eeeb0 | 0x5d8010 | 0x5d81b0 | 0x8071a8 | 0x830af8 | .?AV?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode@@ |
| MultiplayerSiege | 0x7eeea4 | 0x5d8030 | 0x5d81f0 | 0x807158 | 0x830ab0 | .?AV?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode@@ |
| UnholyAlliance | 0x7eee98 | 0x5d8050 | 0x5d8230 | 0x807108 | 0x830a68 | .?AV?$Initializer@VUnholyAlliance@@@MultiplayerGameMode@@ |

RTTI 链订正（对七张表）：vt-4 即 COL（非 R291B 所述 CHD——该例外仅适用于 0x7eed20 的 DynamicVector 表），COL+12 = type_descriptor，MSVC type_info 名称以内联字符串形式存于 td+8（该处第一 dword 0x56413f2e 是 .?A 签名字节而非指针；此前按指针解引用会落到不可映射 RVA）。七名逐类匹配。vt 集合大小 7，槽对集合大小 7，无别名。

Q2 复算（14 个入口，12 个非基类）：

- 地址两两不同：14/14 存在且唯一。12 个非基类槽入口为 0x5d7fd0/0x5d7ff0/0x5d8010/0x5d8030/0x5d8050/0x5d8070/0x5d8090（slot0，含基类）与 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0（slot1）。
- 归一化分组取决于掩码规则，必须连规则一起引用，不可只引用组数：
  - 严格 8 位十六进制掩码（卡 B 规则）：slot0 七体各异（7 组）、slot1 六体各异（6 组），共 12 组。类特异常量被保留。
  - 任意位宽十六进制掩码（主会话规则）：slot0 七体同构塌缩为 1 组、slot1 六体同构塌缩为 1 组，另加基类 slot1 的 2 指令存根，共 3 组。
- 结构事实（不依赖掩码规则）：slot0 七体均为 12 指令、1 次直接 call，结构为「读 al=[esp+4] → push esi → mov esi,ecx → test al,1 → 写 vptr → je → 条件 push esi + call 0x7c8b3d → add esp,4 → mov eax,esi → pop esi → ret 4」；slot1 六体均为 20 指令、2 次直接 call，结构为「push 0x40 → call 0x7c8e17 → add esp,4 → test eax,eax → je → 六次成对 push/mov 传参 → mov ecx,eax → call 类特异函数 → ret 0x18」。两类形状不同，类内同构。
- 类特异常量：slot0 仅 vptr 立即数相同（均为基类 0x7eee74，见下），call 目标同为 0x7c8b3d；slot1 第二 call 各自不同——0x5c5ce0(FreeForAll)、0x5c1470(MPCooperative)、0x5c0dd0(MultiplayerBattle)、0x5c6150(ManBattle)、0x5ca630(Siege)、0x5cb3a0(UnholyAlliance)。

R1 语义风险（审计提出，主会话复算确认）：七个 slot0 构造体第五句全部写 mov [esi],0x7eee74，即**基类 vptr**，没有一个类写自己的 vt（如 0x7eee8c）。因此这七个 vfunc[0] 是继承来的基类初始化器，把对象初始化为基类视图；子类 vptr 的安装点不在这 12 个函数体内，须另证。禁止据此断言「每个 Initializer 构造后即持有自身 vtable」。

## 3 门禁与台账现态

本轮未重跑 check_disc.py；现态沿用 R293DB 实跑：exit 1、2 FAIL（C16 两节 2.348/2.350 低于 floor、C16b 17 节 unpinned），C11 十二个 claims-none 永不 FAIL id 现态说明保留。F23/F35 本轮不裁定、不回填；coverage.tsv/function_atlas.tsv 不可读时禁止预估，86.19% 原值维持。

## 4 边界与纪律

未启动游戏；全语料仅文本行扫描，PE 仅小窗口字节核验；未对整段 .text 开 detail=True；无后台取证孤儿。所有数字先实测再填。运行期构造对象实际 vptr、类特异 call 的落点语义、子类 vptr 安装点留 win-main 或后续静态轮；不扩大到 D2/D4/具名池等已判死线。
