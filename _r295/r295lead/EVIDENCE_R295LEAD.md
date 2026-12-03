# R295 静态本体取证证据（主会话复算 + 跨家族审计）

- 轮次：R295（承接 R294DE 注册函数外部调用者与标签串）
- 工作目录：_r295/r295lead/
- 二进制：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 语料：_r281_lead/insn.tsv，1392706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- 未启动 gamemd.exe；全程只读 PE + TSV；无 capstone 整段 detail 扫描；无取证孤儿进程。

## 一 · 本轮待回答的游戏代码问题与区分性观察

- Q1：0x52caf6 的 call 0x5d7ce0 是模式表注册总入口，还是初始化期一次性钩子？区分观察：宿主自身语言字符串、call/jmp 静态入边数、栈帧与全局数据写入形态。若宿主打印 Game Init Completed 且零 call/jmp 入边，则 H2（一次性初始化钩子）成立。
- Q2：0x5d7ce0 内六分支是否同构，所谓 0x7eeebc 无 push 标签是否为语义例外？区分观察：每条 vptr store 的前后 push 字符串、call 0x7b4630/0x5d7590/0x7b46f0 的实参寄存器与栈槽偏移。若六条都有标签且实参序列仅槽位递增，则 H1（同构）成立。

## 二 · Q1 结论 H2（初始化期一次性钩子）

1. 宿主函数 0x52c9c4..0x52cb4c = 101 条连续指令，末 ret 0x52cb4c（字节 c3）；尾声 0x52cb46 add esp,0x2f30（81c4302f0000）回收 0x2f30 字节栈帧。
2. 0x52caf6 字节 e8e5b10a00，TSV 与 pefile 按 VA→文件偏移读取逐字节一致，rel32 0xab1e5 反算目标 0x5d7ce0。
3. 0x52cae9 push 0x825cf0（68f05c8200）→ C 字符串 Game Init Completed.\n；0x52cad7 push 0x825d08（68085d8200）→ Init Commands\n；两条分别作为 call 0x4068e0 的实参（0x52caee / 0x52cadc）。
4. call/jmp 静态入边：0x52c9c4 = 0、0x52caf6 = 0、0x5d7ce0 = 1（唯一来源 0x52caf6）。注意口径：全分支口径下 0x52c963 jne 0x52c9c4 存在，故只宣称零 call/jmp 入边，不宣称零所有分支入边。
5. 全局写 7 条/7 VA；mode 结构数组初始化循环 0x52ca99..0x52cac1，步进 add ecx,0x70，上界 0xa8d5a8，跨度 0x380/0x70 = 8 次迭代。
6. 正控：4 个一次性初始化函数均零 call/jmp 入边且带初始化类字符串；负控：2 个构造器（0x556090 1 caller、0x414290 2 caller）均无 Game Init 字符串。裁决 H2，H1 被排除；不推运行期对象身份。

## 三 · Q2 结论 H1（六分支同构）

1. 0x5d7ce0 CFG 函数体与线性区间 0x5d7ce0..0x5d7e49 完全一致（89 条指令），入口 83ec1c（sub esp,0x1c），末 ret 0x5d7e49（c3）；0x5d7cd6 是上函数 ret，不是入口。
2. 六处 vptr 栈槽 store 按地址升序为 0x5d7d45→0x7eeebc、0x5d7d6c→0x7eeeb0、0x5d7d98→0x7eeea4、0x5d7dc4→0x7eee98、0x5d7df0→0x7eee8c、0x5d7e1c→0x7eee80；PE 原始字节分别 c7442410bcee7e00 / c7442410b0ee7e00 / c7442414a4ee7e00 / c744241898ee7e00 / c744241c8cee7e00 / c744242080ee7e00，与 TSV 逐字节一致。
3. symbols.json 中六个 imm 全部命中 vtable_va，对应 Initializer 子类依次为 MultiplayerBattle / MultiplayerManBattle / MultiplayerSiege / UnholyAlliance / FreeForAll / MPCooperative；store 顺序与枚举升序相反（Battle 先、Cooperative 末）。此结构性观察不作运行期语义归因。
4. 六条 push 字符串标签全部存在：0x5d7d3c 0x830c00 Battle、0x5d7d74 0x830bf4 ManBattle、0x5d7da0 0x830bec Siege、0x5d7dcc 0x830be4 Unholy、0x5d7df8 0x830bd8 FreeForAll、0x5d7e24 0x830bcc Cooperative。所谓 0x7eeebc 无标签是卡面口径误植：它是第一个 store，前置 Battle 标签；store 之后有标签的分支为 5。
5. 调用序列同构：push 标签 → mov [esp+off],vptr → lea ecx,[esp+0xc] → call 0x7b4630 → lea edx,[esp+off] / lea ecx,[esp+8] → call 0x5d7590 → lea ecx,[esp+8] → call 0x7b46f0；六分支仅 off 由 0x10 递增至 0x20。关键调用字节：0x5d7e13 e8d8c81d00、0x5d7e29 e802c81d00、0x5d7e36 e855f7ffff、0x5d7e3f e8acc81d00。
6. 0x7b4630 函数体 41 条（0x7b4630..0x7b468b）：push ebx/esi/edi、mov esi,[esp+0xc]、mov ebx,ecx、mov [ebx],0、call 0x7c8e17（分配）、mov [ebx],eax、rep movsd/movsb 拷贝字符串、mov eax,ebx、ret 4；间接调用 0，判定为字符串构造薄壳 helper（保留调用方清栈约定）。0x7b46f0 函数体 11 条（0x7b46f0..0x7b4709）：mov esi,ecx、mov eax,[esi]、非空则 call 0x7c8b3d（释放）、mov [esi],0、ret；间接调用 0，判定为析构薄壳 helper。字面量 [ecx]/[edx] 写为 0/0；按寄存器别名 [ebx]/[esi] 计则为 2/1，恰是 ctor 零初始化 + dtor 释放清零形态。
7. 反控：call 0x7b4630 全库 360 caller、排除本函数 6 处后抽 20；call 0x7b46f0 全库 908 caller、排除 6 处后抽 20；形态同类，反控 PASS。

## 四 · 子代理调度与跨家族审计

- 执行卡 #1376（R295A，work/cn:hy4flash-free/exec）31 轮 / 4.53 分，无 OVERTIME，交付 R295A_REPORT.md + R295A_result.json，裁决 H2。
- 执行卡 #1377（R295B，work/cn:hy4flash-free/exec）21 轮 / 3.08 分，无 OVERTIME，交付 R295B_REPORT.md + R295B_result.json，裁决 H1；子代理自报 JSON 中 nearest_push_before 因 minlen=3 过滤短串多为 None，报告用 minlen=1 已正确解析，主会话复算采纳报告口径。
- 审计卡 #1378（R295AUD，work/cn:deepseek-v4.1-flash/audit）35 轮 / 10.7 分，[OVERTIME 10.7' vs 8']；交付 R295AUD_audit.py + R295AUD.md，A 组 5/5 PASS、B 组 3/5 PASS，2 条 REFUTED 均为卡面锚点错误（imm 顺序与标签总数），非产物错误。
- 审计另提三项由主会话复算：① 0x52c963 jne 0x52c9c4 存在 ⇒ 措辞改为零 call/jmp 入边；② 六 imm 降序对应枚举逆序；③ 被审 R295B 产物审计期间被重写（VERDICT H2→H1），以最终 7da71c4d… 快照为准。
- 主会话独立复算：lead_recalc_A 13/13 PASS；lead_recalc_B 23 PASS / 1 FAIL（卡面 5 标签预期错误，复算为 6 标签后订正，数据无矛盾）；lead_followup 9/9 PASS（全分支入边、符号表六类、降序、标签 6、两 helper 函数体）。合计 45 PASS / 1 脚本口径假 FAIL。
- 审计员结论未直接采信，全部经主会话脚本复算采纳。

## 五 · 门禁与台账现态

- check_disc（lead/next_re_20261117_r14/check_disc.py）exit 1，2 FAIL：C16 348/350 两节缺 2/12 字节；C16b 21 unpinned（新增 2.437 后预期 22，结构性递增）。C19/C20 绿，FACT_INDEX V657 指针 sha 54ba09d8/571709 字节，三路一致。
- FACT_INDEX 未升 V658：R294 已验证逐 fid 证据底数未同步，本次不改指针；本轮证据待后续版本目录 + 指针 + 门禁重钉流程统一收录。
- 四件套：R14_COMMON 2.437、台账 §1490、LEAD_LOCK 新字母段、STATUS_BOARD 第 295 轮记录；先归档最早 2 段至 BOARD_ARCHIVE，保持 BOARD_ARCHIVE CR=2952 / STATUS_BOARD CR=0 且行数 <= 300。
- 所有备份在 R17_LEAD_BASELINE/ 以 wx 独占创建，断言旧 sha256 与 CR，一次性写入并回读校验。
