# R296 静态本体取证证据（主会话独立复算 + 跨家族审计）

- 轮次：R296（承接 R295LEAD 的 0x5d7ce0 六分支与共享调用 0x5d7590）
- 工作目录：`_r296/r296lead/`
- 二进制：`ra2bench/gamemd.exe`，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 语料：`_r281_lead/insn.tsv`，1392706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- 符号：`out/reverse/symbols.json`，988 classes，sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- 未启动 gamemd.exe；全程只读 PE/TSV/symbols；无整段 capstone detail 扫描；无取证孤儿进程。

## 一 · 本轮待回答的游戏代码问题与区分性观察

- Q1：0x5d7ce0 六分支给栈上对象安装六个 Initializer 子类 vptr 后，slot1 虚函数是否是各自独立的工厂实现，还是共享跳板或相同字段写入？区分观察：六个 slot1 地址、函数体指令数、mov 字段写入集合、tail-jmp 关系、第二直接 call 目标与分配尺寸。
- Q2：六个分支共享的 `call 0x5d7590` 是否用传入对象的 vptr 分派到子类特异逻辑并写全局注册表？区分观察：间接 call 前 vptr 加载来源、全局地址读写、全语料静态入边数、INI 源字符串与容器类型。

## 二 · Q1 结论：六个 slot1 是各自独立的工厂薄壳，差异在分配尺寸与 callee 而非本体字段写入

1. symbols.json 精确映射（vtable_va → 类 → slot0/slot1）：0x7eeebc → MultiplayerBattle（0x5d7ff0 / 0x5d8170）；0x7eeeb0 → MultiplayerManBattle（0x5d8010 / 0x5d81b0）；0x7eeea4 → MultiplayerSiege（0x5d8030 / 0x5d81f0）；0x7eee98 → UnholyAlliance（0x5d8050 / 0x5d8230）；0x7eee8c → FreeForAll（0x5d8070 / 0x5d8270）；0x7eee80 → MPCooperative（0x5d8090 / 0x5d82b0）。六个 slot1 地址互异且全在 .text 内。
2. 六个 slot1 函数体各 22 条指令、零直接 jmp、零函数体重叠、`mov [reg+off],src` 写入全为 0；此前假设的“本体差异字段写入”被排除。
3. 六个 slot1 的骨架相同：push 分配尺寸 → call 0x7c8e17 → add esp,4 → test eax,eax → 分配失败返回 0 并 `ret 0x18` → 成功路径 6 次栈读取与 6 次 push → `mov ecx,eax` → call 专属构造函数 → `ret 0x18`。两个 ret 分别为成功/失败路径。
4. 差异点：五个 `push 0x40`（6a40）与 MPCooperative `push 0x344`（6844030000）；专属构造函数依次为 0x5c0dd0（Battle）、0x5c6150（ManBattle）、0x5ca630（Siege）、0x5cb3a0（UnholyAlliance）、0x5c5ce0（FreeForAll）、0x5c1470（MPCooperative），六个互异；相应裸字节 `e82d8cfeff / e86ddffeff / e80d24ffff / e83d31ffff / e83ddafeff / e88a91feff` 均经 TSV 与 PE 按 RVA 逐字节核对一致。
5. worker A 的机械 VERDICT=H2 仅因六个写入集合都是空集而触发；其自身澄清明确指出 tail-jmp 机制被证伪（shared_jmp/cross_slot/jmp_targets_outside_own_body 均为空）。本轮采用实质结论：六个独立工厂薄壳，六组 callee 互异，本体无字段写入；字段名差异需继续进入六个专属构造函数内部追查，属下一轮未取得项。
6. 正控：两个非 Initializer 普通虚函数 0x4913f0 / 0x4924c0 各 24 指令、有字段写入；负控：0x4010b4 单条 ret 与虚表数据地址 0x7eeebc 不构成函数体。
7. 追入专属构造函数的额外静态闭合：五个薄壳构造函数 0x5c0dd0 / 0x5c6150 / 0x5ca630 / 0x5cb3a0 / 0x5c5ce0 各 20 指令 / 1 次 call / 1 条内存写，分别在 0x5c0df8 `c70684e17e00`、0x5c6178 `c7060ce57e00`、0x5ca658 `c706fce67e00`、0x5cb3c8 `c70614e87e00`、0x5c5d08 `c70624e47e00` 把 0x7ee184 / 0x7ee50c / 0x7ee6fc / 0x7ee814 / 0x7ee424 写入 [esi]；symbols.json 逐一解析为 MultiplayerBattle / MultiplayerManBattle / MultiplayerSiege / UnholyAlliance / FreeForAll，与六个 slot1 的子类一一对应。MPCooperative 的 0x5c1470 不同：先 `mov ecx,edi` 调基类构造 0x5d5b60，再在 `lea esi,[edi+0x58]` 处初始化内嵌容器并写 0x7ee370（`?$DynamicVectorClass@PAUNodeNameType@@`）与 [esi+0x14]=0xa、[esi+0x10]=0，随后 `lea esi,[edi+0xc4]` 循环 8 次初始化另一组内嵌对象；全函数 159 指令 / 15 次 call（12 直接、去重 11，另 3 间接）/ 26 条内存写。此观察只证明静态构造链一致，不推断运行期对象身份。

## 三 · Q2 结论：0x5d7590 是 MPModesMD.ini 解析与全局 MultiplayerGameMode 列表注册器，不按传入对象 vptr 分派

1. 函数体 472 条指令，入口 `sub esp,0x114`（81ec14010000），唯一 ret 0x5d7cc8（c3）；直接 call 目标去重 27 个；间接 call 三条：0x5d79d0 `ff5204` call [edx+4]、0x5d7b16 `ff5008` call [eax+8]、0x5d7bcc `ff5208` call [edx+8]。
2. 0x5d761d `c7442478f4a57e00` 把 `0x7ea5f4` 写入栈槽 [esp+0x78]；0x5d79b5 `8b4c2478` mov ecx,[esp+0x78]；0x5d79be `8b11` mov edx,[ecx]；0x5d79cf push 参数后 0x5d79d0 `ff5204` call [edx+4]。symbols.json 精确解析 0x7ea5f4 为 INIClass 虚表；0x830a18 C 字符串为 `MPModesMD.ini`。即该虚调用来自内部 INIClass 对象，不是六分支传入对象的 vptr。worker B 报告把此处的 ecx 别名笼统描述为“传参对象的 vptr”属过度归因，已由主会话复算订正。
3. 另外两条间接 call 取 0xabfda0 处的容器 vptr：0x5d7b0a `a1a0fdab00` / 0x5d7b16 `ff5008`，0x5d7bbd `8b15a0fdab00` / 0x5d7bcc `ff5208`；0x7eed20 在 symbols.json 中为 `?$DynamicVectorClass@PAVMultiplayerGameMode@@`，0x5d79f5 `bf20ed7e00` 以该 vtable 地址初始化容器对象。静态结构上，解析结果经 0x7a75/0x7a7b 的 [0xabfda4] 索引比较与 0x7b44/0x7b4d 或 0x7c07/0x7c10 的指针写入落入全局动态数组，并由 0x5d7c14 `inc [0xabfdb0]` 维护长度；具体插入位置与运行期内容不作断言。
4. 八个全局地址的访问计数（操作数文本含该地址）：0xabfda0 6 条、0xabfda4 8 条、0xabfda8 5 条、0xabfdac 3 条、0xabfdad 5 条、0xabfdb0 10 条、0xabfdb4 6 条、0xabfd70 7 条，合计 50 条；按指令类别重算为 28 条 `mov [global],src` 存储 + 1 条 `inc [0xabfdb0]` RMW + 18 条 mov 加载 + 3 条 cmp。worker B 产物在 13:09 被重写为最终版（sha256 ff416832b549d0d8），其“写 28 条”与原始 TSV 一致；早先 13:08 快照的“写 30 条”把两条 cmp 算作写，不采用。本轮采用 28 存储 / 1 RMW / 18 读 / 3 比较的精确口径。
5. 全语料直接 call/jmp 入边恰好 6，来源正是 0x5d7ce0 内六点：0x5d7d5a / 0x5d7d86 / 0x5d7db2 / 0x5d7dde / 0x5d7e0a / 0x5d7e36，无额外来源。
6. 正控：0x5d6d80（函数体 212 条、1 直接 caller）中 0x5d6e1c `8b8134060000` → 0x5d6e47 `ff90ac000000`；0x5d6620（47 条、2 直接 caller）中 0x5d664a `8b4608` → 0x5d6652 `ff500c`；两对 vptr 加载→间接 call 的裸字节均复算一致。负控：0x7b4630（41 条）与 0x7b46f0（11 条）间接 call 均为 0。worker B 的 H1 符合其卡面字面定义（存在虚调用 + 全局写），但实质机制为 INIClass 解析 + 全局列表插入，非按子类 vptr 分派。
7. 静态边界：不推断运行期对象身份、不推断 0xabfda0 等容器的运行期内容；这些留 win-main 动态项。

## 四 · 子代理调度与复算

- 执行卡 #1380（R296A，work/cn:hy4flash-free/exec）：申请 80 轮，实跑 5 轮 / 192 秒，脚本取证 11.347 秒，交付 R296A_REPORT.md + R296A_result.json；数据全部与主会话复算一致；其 H2 标签因写入集合空集而误导，已由报告自身澄清与主会话订正。
- 执行卡 #1381（R296B，work/cn:hy4flash-free/exec）：申请 80 轮，实跑 17 轮 / 385 秒（6.42 分，无 OVERTIME），脚本取证 13.571 秒（报告正文 13.730 秒），交付 R296B_REPORT.md + R296B_result.json + R296B_script.py；472 指令、27 直接 call、3 间接 call、28 存储 + 1 RMW + 18 读 + 3 比较、6 入边均复算一致；INIClass ecx 来源由主会话补充订正。
- 审计卡 #1382（R296AUD，work/cn:deepseek-v4.1-flash/audit，50 轮）：派发成功但子代理未产出报告、wait 流无返回，等待进程在 10 分钟后台上限被终止；记为无结果的超时审计，不引用任何未交付的审计结论。为满足“所有审计结论必须由主会话复算”规则，主会话用 audit_recalc_lead.py 对审计卡 A1-A5/B1-B5 全部 41 项逐条复算，41/41 PASS（含 A4 标签措辞订正、B5 过度归因判定）；该复算不冒充审计员结论。
- 主会话独立复算：lead_recalc.py 于原始 TSV/PE/symbols 上重算六 vtable 映射、六 slot1 函数体、六 call 站点上下文、间接 call 裸字节与全局访问计数；lead_followup.py 20/20 PASS（正反控各 2 条），修正了一处自身断言操作数写反的问题后重跑通过；factory_ctor_followup.py 6/6 PASS（五个薄壳构造 vptr 写入与 MPCooperative 大构造）；global_classify.py 50=28+1+18+3；audit_recalc_lead.py 41/41 PASS。

## 五 · 门禁与台账现态

- check_disc exit 1，2 FAIL：C16 两节 2.348/2.350 缺 2/12 字节；C16b 21 unpinned（新增 2.438 后预期结构性递增为 22）。C19/C20 绿，FACT_INDEX V657 指针 sha 54ba09d8 / 571709 字节三路一致；本轮不升版，逐 fid 证据底数未同步。
- 四件套：R14_COMMON 2.438、台账 §1491、LEAD_LOCK UU 段、STATUS_BOARD 第 296 轮记录；全部备份在 R17_LEAD_BASELINE/ 以 wx 独占创建，断言旧 sha256 与 CR，一次性写入并回读校验。
- 看板写入前 255 行，小于 260，无需归档；保持 BOARD_ARCHIVE CR=2952 / STATUS_BOARD CR=0 且总行数不超过 300。
