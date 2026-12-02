## R287（2026-12-02）· 槽 8（Execute）46 类执行体全表：纯转发 13 / 门禁转发 10 / 自身体 23；分发器 0x6d0680 与槽 8 交集仅 9 个；槽 2 形态 39/5/2/1 与「两个无显示名类」结案；消息 0xa3 的 0x533d20 双调用语义
- 开局问题：R286 结转「46 类槽 8 体语义」。判据：体只含 call 0x73xxxx + ret 4 ⇒ 逻辑在下游；体长 > 3 且 call 前有 test/cmp ⇒ 下游被门禁保护；体内无 0x73xxxx ⇒ 自带执行体
- vtable 全解析：0x7eb84c..0x7ebf7c 步长 0x28 共 47 个，RTTI 47/47（vt-4 的 COL、COL+12 的 TypeDescriptor、名字 TD+8 且 TD 落 .data）；基类 0x7ebe3c = .?AVCommandClass@@，46 派生类槽 8 两两互异；基类槽 8 = 0x4c9150 = xor eax,eax ; ret（两条指令，不是单字节桩）
- 纯转发 13 类（2..3 条 call 0x73xxxx + ret 4）：Deploy 0x536c80→0x730af0、AllToCheer 0x536c00→0x730f30、Stop 0x536b80→0x730ea0、Guard 0x536d00→0x730d60、Scatter 0x536d80→0x730fe0、CenterBase 0x536ea0→0x7315a0、Alliance 0x536f20→0x7318f0、CenterREvent 0x537130→0x734120、CreateTeam 0x535cc0→0x731060、SelectTeam 0x536080→0x7311c0、AddTeam 0x536170→0x7314c0、CenterTeam 0x536260→0x7313a0、Delete 0x537f90→0x731a10
- 门禁转发 10 类（体长在括号内，call 前有判定）：SetDefenseTab 0x535e50(20)→0x7342b0、SetStructureTab 0x535d90(20)→0x7342a0、VeterancyNav 0x5369f0(6)→0x7336c0、HealthNav 0x536950(6)→0x733380、TypeSelect 0x5368b0(5)→0x732cc0、CombatantSelect 0x5367f0(6)→0x732280、PlanningMode 0x536750(6)→0x731a70、BeaconPlacement 0x5370a0(7)→0x731a30、MultiplayerSync 0x537af0(19)→0x735120、Taunt 0x536350(163)→0x7350c0
- 自身体 23 类（体内无 0x73xxxx 调用）：SetInfantryTab、SetUnitTab、NextObject(38)、PrevObject(38)、CenterView(9)、ToggleRepair(4)、ToggleSell(4)、SidebarDown(5)、SidebarUp(5)、Options(2)、SetView1..4(各 20)、View1..4(各 30)、Follow(13)、MultiplayerDebug(8)、ScreenCapture(137)、PageUser(4)、CursorPosition(5)；13+10+23 = 46
- 23 个处理函数无统一 ecx 约定：4 个保存 ecx 为对象（CreateTeam/SelectTeam/CenterTeam/AddTeam，mov ebp|esi,ecx）；Taunt 0x7350c0 与 MultiplayerSync 0x735120 入口 test ecx,ecx 且为 0 时直接返回 0（可选对象指针）；BeaconPlacement 0x731a30 与 PlanningMode 0x731a70 不读 ecx；其余 15 个入口后不读 ecx
- 分发器 0x6d0680 体 0x6d0680..0x6d09b3（ret 前 228 条、ret 8 @0x6d09b3、公共尾 0x6d0995 有 14 条 jmp 汇入）；直接 call 27 处，落 0x73xxxx 的 15 处且互异，其中只有 9 个是槽 8 转发目标（0x730af0/0x730d60/0x730ea0/0x730f30/0x731060/0x7311c0/0x7313a0/0x731a30/0x731a70），另 6 个 0x730990/0x730a10/0x7310d0/0x731a50/0x731af0/0x732950 是分发器专用目标
- 分发器内 6 处间接 call：0x6d06ba [eax+0x38]、0x6d0883 [edx+0x34]、0x6d08c8 [edx+0x30]、0x6d08e6 [eax+0x38]、0x6d0932 [edx+0x34]、0x6d095e [eax+0x38]；cmp eax,dword ptr [0xb0cXXX] 8 处、互异全局 7 个（0xb0cd28 两次均为区间上界，无 handler 直连），6 处直连 handler：0xb0cb3c→0x731a30、0xb0c1b8→0x730f30、0xb0cb20→0x730af0、0xb0cb68→0x730d60、0xb0cb6c→0x730ea0、0xb0cb38→0x732950
- 槽 2 全表 47 行：39 类 TXT 模板体（push TXT id / push 0x825fb8 = D:\ra2mdpost\Init.CPP / xor edx,edx / mov ecx,TXT 键 / call 0x734e60）+5 类 Team 先取 [ecx+4] 拼串（TXT_CREATE_TEAM 0x826f94 id 0x1815、TXT_SELECT_TEAM 0x8270e8 id 0x1894、TXT_ADD_SELECT_TEAM 0x827148 id 0x18b6、TXT_CENTER_TEAM 0x8271b0 id 0x18d9、TXT_TAUNT_NUMBER 0x827204 id 0x1900）+2 类直接返回 UTF-16LE 宽串（MultiplayerSync 0x537ad0→0x82794c "Game sync logging"、MultiplayerDebug 0x537a70→0x8278c0 "Multiplayer debug info"）+1 基类转发 0x535cf0 = mov eax,[ecx] ; jmp [eax+0x10]；44 个 TXT id 互不重复，范围 0x1815..0x2027
- 结案 R285 遗留「槽 2 两个无显示名类」：这两类不是无显示名，而是绕过 TXT 表直接用宽串，故按 TXT id 统计时显示为空
- 消息 0xa3（0x5fb320，932 条 / 14 个 ret 全 ret 0x10 / 首条 sub esp,0x11c）：子 id 链 0x5fb63f cmp eax,0x4cd + jg 0x5fb8da + je 0x5fb6fe，0x5fb650 sub eax,2、0x5fb655 sub eax,0x4c5、0x5fb8da sub eax,0x4cf、0x5fb8e5 dec eax、0x5fb8ec sub eax,0x1b6。子 id 0x4c7 → 0x5fb6dd call 0x533d20，出参 *[esp+0x10] = 2、返回 1 ⇒ 重载热键表；子 id 0x685 → 0x5fb8f7 排序 0x87f680（call 0x7c8b48 + 比较器 0x48bc20）后 for esi < [0x87f684] 逐条 call [edx+4] 取槽 1 键串并 call 0x5275c0（SaveToINI），出参 = 1 ⇒ 保存热键表；0x5fba32 走 0x4739f0 KEYBOARDMD.INI + 0x65d190 后 call 0x533d20 ⇒ 整表重建。失败尾 0x5fbed7 同样 mov eax,1，返回值不区分成败。注册点 0x5fbef0（mov edx,0x5fb320 @0x5fbef4、mov ecx,0xa3 @0x5fbef9）
- 0xb7883c 落 .data（RVA 0x77883c）但 r2o = 7833660 超出文件长 4825360 ⇒ 运行期零填充 BSS，不是代码也不是初始化常量；主路径 0x55dee0 无命中回退到它只能是全零默认对象
- 复算终态：_r287b/m11_final.py 9 PASS/0 FAIL、m12_recheck.py 19 PASS/0 FAIL、m13_msga3.py 12 PASS/0 FAIL、m14_audit_recalc.py 8 PASS/0 FAIL、m15_table.py 47 行全表；门禁 check_disc.py（R166）exit 0，C16 floor pin b1b115a65c16f2ab（342 节全钉 unpinned 0），C19 6de76442 / C20 三路一致
- 子代理：#1056 hy4flash-free/exec R284_A_DISPATCHMAP 26 轮 5.1 min（表一 7 行 / 表二 11 行 / 表三 23 函数，正反控 8 项全 PASS，并纠正我卡面「前置 6 个 0x90」实为 4 个）、#1057 hy4flash-free/exec R284_B_SLOT2NAME 10 轮 1.5 min（47 行槽 2 全表、形态 39/5/2/1、44 个 TXT id 无重复，正反控 7/7，并纠正我卡面「形态甲 43 个」与 47 总数矛盾）、#1058 deepseek-v4.1-flash/audit R284_C_AUDIT（A1/A2/A5 CONFIRMED，A3/A4/A6/A7/A8/A9 PARTIAL；4 条 PARTIAL 经 m14 复算判为审计脚本口径缺陷：转发形态定义过窄、op_str 整串比对、区间上界未区分、把基类槽 1 当槽 2 读）；三卡无 OVERTIME
- 未取得：① 23 个 0x73xxxx 处理函数字段语义（+0x214 91 处 / +0x21c 1175 处 / +0x1ed 50 处 / +0x81 226 处 / +0x83 65 处归属未收敛）；② 分发器专用 6 目标语义；③ 0x80f0/0x80f1 复合副作用分支（0x750920 + 0x724730 + [esi+0x5544]/[esi+0x5545]）；④ Digest 0x81bfe0 三项写入侧；⑤ 0x69a120 第 4 条 0x1bc 路径；⑥ TypeList<DiskID> 与 MISSIONS.YRO 映射；⑦ FACT_INDEX 引脚
- 下轮待办：R288 gamemd.exe 静态本体：(1)【最高】23 个 0x73xxxx 处理函数中体长最大的三个（0x730af0 203 条 Deploy、0x732280 252 条 CombatantSelect、0x733380/0x7336c0 各 194 条 HealthNav/VeterancyNav）的字段读写集合与全局引用，据此把 +0x214/+0x21c/+0x1ed 三字段收敛到具体对象类型；(2) CreateTeam 0x731060 的 +0x21c 间接对象（0xa8ec7c 列表元素 +0x21c 取值后读 +0x1ed）与 +0x214 队伍索引写回语义；(3) 分发器专用 6 目标 0x730990/0x730a10/0x7310d0/0x731a50/0x731af0/0x732950 的入口约定与调用来源；(4) 0x80f0/0x80f1 两分支的 [esi+0x5544]/[esi+0x5545] 双标志语义；(5) Digest 校验 0x81bfe0 三项写入侧与 0x5275c0 SaveToINI 完整体；(6) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支找自然真实行、C20 realpath/inode 一致性；(7) FACT_INDEX 引脚（版本目录+指针+门禁重钉单独一轮）。禁投项与元审计红线不变
## R288（2026-12-02）· Techno+0x21c 标量定案（10 写站点零指针形态）+ 0x50b6f0 双分支（战役双字节 OR / 非战役单例比较）+ 0xa8ec78/0xa8ecb8 两容器 RTTI 直证 + 看板归档 R280/R290
- 基准状态：R14_COMMON §2.356 (CR=1081) | 台账 §1409 (CR=337) | LEAD_LOCK SL (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：R287 未取得①「+0x214/+0x21c/+0x1ed 三字段归属未收敛」。判据：指针形态要求写站点出现容器元素地址或构造返回地址且读者对 p 发虚调用；标量形态要求写站点全为常量/计数器、读者只做整数比较。实测后者成立
- 主结果 1（+0x21c 十写站点）：9 dword + 1 byte。0x595aa5 89 9e 1c 02 00 00（ebx=0）/ 0x665958 89 ae 1c 02 00 00（ebp，整块清零 0x665928..0x665970 覆盖 +0x1f8..+0x22c）/ 0x669a54 89 86 1c 02 00 00（eax=0x7514d0 返回）/ 0x6f2d1b 89 96 1c 02 00 00（edx=[esp+0x14]，整块构造 0x6f2cf3..0x6f2d2d）/ 0x6f4610 89 9e / 0x701735 89 ae / 0x7018c4 89 81 / 0x707a8e 89 9e / 0x75f1d3 89 96 / 0x69712e c6 85 1c 02 00 00 01。分类：常量零 3、整块成员 2、寄存器直传 4。零处指针形态
- 主结果 2（对齐反控）：0x21b / 0x217 / 0x219 三个非对齐偏移引用数均 0；0x218 = 376、0x220 = 49、0x21d = 1、0x221 = 2 ⇒ 0x21c 的 1259 处引用是真实 dword 字段而非统计噪声
- 主结果 3（0x50b6f0 双分支，订正 R287 单语义）：首 5 字节 a1 38 b2 a8 00，0x50b6f7 75 1d。分支一（[0xa8b238]==0）0x50b6f9 8a 81 ec 01 00 00 读 +0x1ec、0x50b703 8a 81 ed 01 00 00 读 +0x1ed、0x50b70d 33 c0 c3 返 0、0x50b710 b8 01 00 00 00 c3 返 1 ⇒ 双字节 OR；分支二 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 ⇒ (ecx == [0xa83d4c])。0xa8b238 有 30 写站点、值集合 {0,3,4,5,ebx,edi,esi,eax,ebp}（0x52dd61=4 / 0x52dd7f=3 / 0x52e10f=5 为具名模式，0x48cf94 与 0x52e1xx 清 0）⇒ 两分支运行期都可达；0xa83d4c 引用 534 处
- 主结果 4（CreateTeam 0x731060）：39 条、唯一 ret@0x7310ce。0x731072 a1 7c ec a8 00、0x731077 8b 34 b8、0x731083 8b 8e 1c 02 00 00、0x73108d 8a 81 ed 01 00 00、0x731095 e8 56 a6 dd ff、0x73109e 8b 8e 14 02 00 00、0x7310ab c7 86 14 02 00 00 ff ff ff ff、0x7310b5 8a 8e 83 00 00 00（第三条件 [esi+0x83]）、0x7310bf 89 86 14 02 00 00
- 主结果 5（两容器 RTTI 直证）：0xa8ec78 vptr 0x7e17ac = .?AV?$DynamicVectorClass@PAVTechnoClass@@@@（COL 0x7fa640，count 0xa8ec88，cap 常量 0xa @0x4e7a07，ctor 0x4e79e0 写 vptr @0x4e79fd，dtor 0x4e7a20 改 0x7e180c @0x4e7a28）；0xa8ecb8 vptr 0x7e4f64 = .?AV?$DynamicVectorClass@PAVObjectClass@@@@（COL 0x7fd0b0，count 0xa8ecc8，ctor 0x4e7d40 写 vptr @0x4e7d5d，dtor 0x4e7d80 改 0x7e192c @0x4e7d88）
- 主结果 6（BSS 判据）：两块均在 .data 原始数据末端 VA 0x87e000 之外，文件长 4825360 使 raw 偏移 6876280 超长 ⇒ r2o 在段内但 rd 返 0 字节，初值只能来自代码（与 R289 对 0xa8eb60 同机制）
- 主结果 7（+0x1ec/+0x1ed 多类复用）：+0x1ec 引用 173 / 写 13（7 dword + 6 byte），+0x1ed 引用 67 / 写 5（全 byte）。写站点跨至少 4 类：0x4f56e5/0x4f56eb 属 vptr 0x7ea944 DynamicVectorClass@PAUStartingTechnoStruct@HouseClass、0x665916 属 TypeList<int> 0x7e4dd8、0x68ad0c/0x68ad18 所在函数 0x689e8c 写 0x7e4df8 VectorClass@PAVTechnoTypeClass 等 ⇒ 不能按单类定名
- 订正 3 条：R287 把 +0x21c 记为未收敛字段（本轮定为标量并给全表）；R287 对 0x50b6f0 只记单语义（漏 [0xa8b238]!=0 分支）；首版 m20_final.py 两处自测失败经口径订正（C10 dis 窗口 0x80 只解 47 条未达 ret 改 0x200 后 39 条正确；D8 反控误选 +0x1ee 真实字段，改对齐反控）
- 复算与门禁：_r288b/m26_final2.py 36 项 36 PASS / 0 FAIL（self_sha 2b9bdd9094877281）；首版 m20_final.py 48 项 46 PASS / 2 FAIL 保留留痕；check_disc.py（R166）exit 0，C16 342 节全钉 unpinned 0，C19 6de76442 / 531303 / R17_R131_FACTINDEX_V646，C20 三路一致；五 CR 1081 / 337 / 137 / 0 / 2952 写入后复测在位
- 看板归档：本轮 269 行 ≥ 260，先独占备份后归档最早两段（R280 14 行、R290 18 行）到 BOARD_ARCHIVE，看板 269 → 237 行（CR 0），归档 CR 2952 未变；R17_LEAD_BASELINE 三份 .bak 独占创建并断言旧 sha 一致
- 子代理：#1060 hy4flash-free/exec R288_A_PTR21C（80 轮配额）与 #1061 同模型/exec R288_B_FLAGS1EC（80 轮配额）均被 harness 重启中断，实际 0 轮 / 4.55 min 与 4.43 min、无交付物，OVERTIME 如实记录；本轮全部证据由主会话自测取得
- 未取得：① +0x21c 业务名（队伍索引 / 所属方索引 / 引用计数三者未分）；② +0x1ec/+0x1ed 按类分名；③ 0x683633 / 0x6851fc / 0x685659 三处写 0xf4240 属性；④ 0x6f2cd5 与 0x6f2d1b 是否同一构造器两重载
- 下轮待办：R289 继续 gamemd.exe 静态本体取证：(1)【最高】0x669a3f call 0x7514d0 的返回语义与 0x6f2d0b [esp+0x14] 来源，据此定 +0x21c 业务名；(2) 0x665908 与 0x6f2cd5 两个整块初始化函数的对象类型定界（+0x1f8..+0x22c 块归属）；(3) 0x1ec/+0x1ed 按类分名（0x7ea944 / 0x7e4dd8 / 0x7e4df8 三条线）；(4) 0x683633/0x6851fc/0x685659 三处 0xf4240 写入属性；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支找自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变

## R289（2026-12-02）· TechnoClass+0x21c = HouseClass* 定案（推翻 R288 的「标量」裁决）：vtable 槽 9 = 0x6f3f40 的「判空 + 本位 House 单例比较 + +0x41a 逐布尔」形态 + 355 处直接解引用 + [0xa83d4c] = 玩家本位 HouseClass*（对象尺寸 0x160b8）+ 0x7514d0 = 按名查表返回索引（同偏移跨类复用的真因）

- 开局问题：+0x21c 是标量（队伍/所属方索引、引用计数）还是对象指针，指向哪个类。三条判据：① 指针语义必有「读进寄存器后直接作内存基址」站点；② 指针消费者必是「判空 + 与单例比较 + 派生缓存布尔」；③ R288「零处指针形态」只要一条直接解引用即被推翻。三条全命中。
- TechnoClass 身份：0x7f4960 的 RTTI = .?AVTechnoClass@@（vt−4 取 COL、COL+0xc 取 TD、TD+8 取名）；构造器 0x6f4500 于 0x6f450d c7 06 60 49 7f 00 写 [esi]=0x7f4960，0x6f4515 / 0x6f451c / 0x6f4523 写 +4/+8/+0xc = 0x7f4944 / 0x7f493c / 0x7f4934（四条同 RTTI 视图）；0x6f4610 89 9e 1c 02 00 00 清 +0x21c、0x6f4616 88 9e 1a 04 00 00 清 +0x41a；0x6f4623 b9 78 ec a8 00 + 0x6f462c ff 52 10 把 this 登记进 0xa8ec78（DynamicVectorClass<TechnoClass*>，R288 已直证）。
- 唯一消费者 = vtable 槽 9 = 0x6f3f40：0x6f3f43 8b 86 1c 02 00 00 读 +0x21c；0x6f3f49 85 c0 + 74 18 判空；0x6f3f4d 39 05 4c 3d a8 00 与 [0xa83d4c] 比较；0x6f3f55 c6 86 1a 04 00 00 01 相等写 +0x41a=1；0x6f3f5e c6 86 1a 04 00 00 00 不等写 0；0x6f3f65 起 call [eax+0x84]。⇒ +0x21c 是指针，+0x41a 是「是否本位玩家」缓存布尔（九写者中 6 处为本位玩家重算：0x6f3f55 / 0x6f3f5e / 0x7018dd / 0x7018e8 / 0x701751 / 0x707a94）。
- [0xa83d4c] = 玩家本位 HouseClass*：0x688109 89 2d 4c 3d a8 00 存 ebp，被 0x6880ff 85 c0 + 0x688107 75 0d 门控（[esp+0x10]==0）；ebp 由 0x687fc3 call 0x4f54a0 返回（0x687fc8 8b e8），分配点 0x687f9b 68 b8 60 01 00 push 0x160b8 + 0x687fa8 call 0x7c8e17；0x4f54a0 于 0x4f5dcc c7 45 00 a0 a8 7e 00 写 [ebp]=0x7ea8a0 = .?AVHouseClass@@；同站点 0x68810f c6 85 ed 01 00 00 01 置 +0x1ed=1。HouseClass 构造器 1023 条、首 ret 0x4f6537、最大字段 0x160b4、对象尺寸 0x160b8。
- 0x50b6f0 实参即 HouseClass*：0x50b6f9 / 0x50b703 读 [ecx+0x1ec] / [ecx+0x1ed]，正是 0x4f56e5 88 9d ec 01 00 00 / 0x4f56eb 88 9d ed 01 00 00 的清零点；模式非 0 分支 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 = (ecx == 本位 House)。217 个直接调用点中 174 个 ecx 由 mov ecx,[X+0x21c] 装入（8 指令窗口 146 个）；CreateTeam 0x731083 / 0x73108d / 0x731095 即此链。
- 直接解引用 355 处（判据：mov REG,[BASE+0x21c] 后 8 条内以 REG 为基址且此前未重定义）：0x413f98 → 0x413fa3 8b 40 34、0x4140d6 → 0x4140dc、0x415a60 → 0x415a66、0x43bf0b → 0x43bf11、0x44004f → [eax+0x5778]、0x7398de → 0x7398e4 读 [eax+0x5708] 且 0x7398f3 写 [edx+0x5750]。
- 字段包含律：83 个互异解引用偏移中 75 个落 HouseClass 构造器 [ebp+off] 写集合；8 个未命中 0x108 / 0x258 / 0xe54 / 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750，其中 0x5704 后 call [edx+0x14]（子对象虚调用）、0xe54 六写者邻近无 HouseClass vptr；TechnoClass 侧最大字段仅 0x514 ⇒ 量级不符，主结论不受影响。
- 同偏移跨类复用真因：0x669a54 所属函数两次 call 0x7514d0（0x6699fe / 0x669a3f）；0x7514d0 = 按名查表返回索引（0x75151b 8b c6 返 esi、0x751516 83 c8 ff 返 −1、表基址 [0xb1d37c]、计数 [0xb1d388]、初始化 byte [0xb1d384] 唯一写 0x750311=1、比较器 0x7c8d20 为 ASCII 折叠 strcmp：0x7c8d4a 2c 41 / 3c 1a / 1a c9 / 80 e1 20 / 02 c1 / 04 41）；该处 +0x21c 存索引。
- 对齐反控：+0x218 引用 416、+0x220 引用 70、+0x21a 与 +0x21b 引用 0、+0x21d 与 +0x21e 各 1 ⇒ 0x21c 的 1302 条引用是真实对齐 dword 字段。
- 复算：_r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL；m39_deref.py / m40_offsets.py / m45_gaps.py / m46_gapctx.py 为明细。全部复用 _r281_lead/insn.tsv，未重扫 .text、未对整段开 detail。首版 m14/m15/m16 因操作数空格归一化与「目的/源」判定口径出过 2 次空表，已改判据并保留脚本。
- 四件套：R14_COMMON 2.357（CR 1081，LF 20145→20169）、台账 §1410（CR 337，LF 52008→52030）、LEAD_LOCK SM（CR 137，LF 12155→12181）、看板第 289 轮（CR 0）；四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 子代理：#1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 差异定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全部对上，主体类 vptr 如实报不确定）、#1066 deepseek-v4.1-flash/audit R289_C_AUDIT 24 轮 11.6 min（预算 2 min，OVERTIME 如实记录）。
- 跨家族审计 #1066 与复算：A1/A2/A3/A4/A6 CONFIRMED、A5 CONFIRMED（限定 TechnoClass 作用域）、A7 PARTIAL（0x7018c0 全语料 0 call/jmp、全镜像 0 指针引用，仅能字段配对软归属）；反控 1 成立（9 个对象写站点中 4 硬归属 + 1 软归属、4 处不可归属）、反控 2 判「0 处直接解引用」不成立并给 0x6f9f42 8b 8e 1c 02 00 00 → 0x6f9f48 8a 81 ec 01 00 00 读 House+0x1ec 的闭环硬例、反控 3 指出 0x69712e 为 byte 写且 0x697135 写 +0x21d ⇒ 该类同偏移是字节语义。主会话 _r289/m48_audit_recalc.py 15 PASS / 0 FAIL 逐条复算并采纳五条订正：0x6f4623 是 mov ecx,0xa8ec78（call 在 0x6f462c ff 52 10、0x6f4628 传 &this）；0x7018c0 软归属；0x6f9f48 House+0x1ec 闭环；0x69712e/0x697135 字节语义；0x4f54a0 返回 this（0x4f652f 8b c5、0x4f6537 c2 04 00）且 0xa83d4c 两处清零前有 33 db。审计 0 条 REFUTED、0 条与本方冲突；结论作用域据此限定为「TechnoClass 的 +0x21c 是 HouseClass*」。
- 未取得：① 0x68ace9 的索引来源 [0xa8022c]+idx*4；② HouseClass +0x1ec 业务名；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。
- 下轮待办：R290 继续 gamemd.exe 静态本体取证：(1)【最高】0x68ace9 的 [0xa8022c]+idx*4 索引来源与 0x52d9c9 / 0x685231 两处清零的上游条件，定 [0xa83d4c] 的生命周期；(2) HouseClass +0x1ec 置 1 路径（0x6880ad 的 [esp+0x10]==0 语义）与 +0x1ee（0x7398ff 写 1）三者关系；(3) 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750 五个子对象视图的类型归属（0x445265 的 call [edx+0x14] 与 0x7398de 的写点）；(4) 0x6f3f40 后续 [eax+0x84] 调用链与 +0x514 字段用途；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支找自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。
## R290（2026-12-02）· 名册 [0xa80228] = DynamicVectorClass<HouseClass*> 直证 + 0x50c170 按名查索引（名字字段 +0x15ff4 共 21 字节）+ 0x68ace9 索引链闭合「[Basic] Player 选本地 House、未命中回落 0」+ 模式 4 分支方向订正

- 开局问题：R289 结转「0x68ace9 的 [0xa8022c]+idx*4 索引来源未定」。候选 E1 按名查表求索引 / E2 固定常量 0。判据：0x50c170 是否含逐字节串比较、命中返下标、未命中返 -1，且调用点把 -1 改 0。三条全命中 E1。
- 容器直证：ctor 0x4e6ce0 于 0x4e6cfd c7052802a800e49e7e00 写 vptr 0x7e9ee4 = .?AV?$DynamicVectorClass@PAVHouseClass@@@@；0x4e6ce7 a32c02a800 清 Items、0x4e6d11 a33802a800 清 Count、0x4e6d07 置 Growth=0xa、0x4e6cf1 置 +0xc=1。dtor 0x4e6d20 于 0x4e6d28 切 vptr 0x7e9f04 = .?AV?$VectorClass@PAVHouseClass@@@@（基类视图，非第二容器）。布局：+0 vptr / +4 Items 0xa8022c / +8 Capacity 0xa80230 / +0xc、+0xd 标志 0xa80234、0xa80235 / +0x10 Count 0xa80238 / +0x14 Growth 0xa8023c。
- 查表成员 0x50c170：0x50c173 读 Count、0x50c184 空表即 -1、0x50c186 8b2d2c02a800 取 Items、0x50c18c 8b7d00 取首元素、0x50c192 81c7f45f0100 加 0x15ff4 取名字、0x50c19a f2ae repne scasb、0x50c1c2 3a1e 与 0x50c1cf 3a5e01 逐字节比、0x50c1f1 83c504 步长 4、两条 ret：0x50c202（0x50c1fb 83c8ff 返 -1）与 0x50c20c（0x50c206 8bc2 返 edx）。ecx 是待查字符串指针（0x50c180 存 [esp+0x10]、0x50c1ba 载 esi 按字节比，函数体内无 [ecx+off] 字段读）。
- 8 个直接调用点：0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b / 0x68acd4 / 0x74330f；7 处紧跟 cmp,-1；唯一不判空的 0x4752ad 把返回值当移位位数（0x4752b7 8bc8、0x4752b9 d3e2 shl edx,cl），不做数组下标 ⇒ 全语料不存在 -1 索引读 [0xa8022c]-4。
- 索引链闭合：0x68acaa a138b2a800 + 0x68acaf 85c0 + 0x68acb1 754c 门控 [0xa8b238]==0；0x68acb3 lea ecx,[esp+0x24]；0x68acb7 6a14 长度 0x14；0x68acb9 51；0x68acba push 0x889f64 空串默认；0x68acbf push 0x82bfa4 "Player"；0x68acc4 push 0x82bf9c "Basic"；0x68acc9 8bcf；0x68accb call 0x528a10（通用 INI 读，全语料 650 调用点，5 实参 + ecx=this）；0x68acd4 call 0x50c170；0x68acd9 83f8ff / 0x68acdc 7502 / 0x68acde 33c0 回落 0；0x68ace6 8b0482 [edx+eax*4]；0x68ace9 a34c3da800 写 [0xa83d4c]；0x68acee 8b4034、0x68acf1 8b88b8000000、0x68acf7 898e741c0000。
- 名字字段 +0x15ff4 = 21 字节：ctor 0x4f5d41 889df45f0100 清首字节；名字之后的下一个字节字段 +0x16009（0x4f5d4d）；0x16009-0x15ff4=0x15。落名两处均 5 dword + 1 字节：0x4f62e9 b905 / 0x4f62f8 f3a5；0x68802d b905 / 0x688038 f3a5 / 0x68803a a4。与 INI 长度 0x14 互洽。
- 模式 4 方向订正：0x687fce 833d38b2a80004 + 0x687fd5 7573 jne 0x68804a，落点 0x68804a ba8cdc8300 才是模式 4，用字面量 0x83dc8c "<human player>"（0x688059 6a14、0x68805f push 目标、0x688065 call 0x7c91d0）；非模式 4 才走 0x7b66d0->0x7b7f90->0x7b6760->0x7b5400->0x688012。R289 叙述相反，本轮订正。两条分支同落 [ebp+0x15ff4]（0x68801f / 0x688072 均 8d85f45f0100）。0x689e90 读 Header/StartX/StartY（0x83de68 / 0x83de70 / 0x83de60）并在 0x68acff 回调 0x687f10；0x687f10 调用点仅 0x68745e 与 0x68acff。
- 0xa83d4c 4 写站点：0x52d9de / 0x685231 清零（前各 33db）；0x688109 892d4c3da800 写 ebp（0x688107 750d 门控 [esp+0x10]==0，该槽 0x687f66 置 -1、0x687f88 被选中索引覆盖、0x687fa0 8b1c86 取元素）；0x68ace9 a34c3da800。标志位 0x68810f +0x1ed=1、0x68ad0c +0x1ec=1、0x68ad18 +0x1ed=1。
- 0x50b6f0 三返回谓词：0x50b70d 33c0c3 返 0、0x50b710 b801000000c3 返 1、0x50b71e 3bca0f94c0 同一性比较；217 直接调用点、0 立即数引用（不进 vtable）。+0x1ec 13 写（4 byte + 9 dword）、+0x1ed 5 写（全 byte）、+0x1ee 8 写（全 byte）；+0x1ec 跨 5 类名（DynamicVectorClass@PAVTagClass / ObjectTypeClass / XSurface / TypeList@PBVVoxelAnimTypeClass / 不可归属）⇒ 多类复用。一致性检查：+0x1f0 写站点 14 != 13。
- 复算：_r290/m02_final.py 35 PASS/0 FAIL、m03_offsets.py 17 PASS/0 FAIL、m04_namechain.py 21 PASS/0 FAIL；三脚本只读 _r281_lead/insn.tsv 与 _r287b/lib.py，未重扫 .text、未开 detail、无孤儿进程。i686-w64-mingw32-objdump 对 0x68acb3..0x68ad70 共 33 条与 Capstone 完全一致。
- 子代理：#1068 hy4flash-free/exec R290_A_50C170（0x50c170 语义 / 8 调用点 / BSS / 步长 4 全 CONFIRMED，并修正我卡面「ecx 是 this」为「ecx 是字符串指针」）、#1069 hy4flash-free/exec R290_B_GLOBAL（0xa8022c 2 写站点、两 RTTI 0x7e9ee4/0x7e9f04、字段布局、0xa83d4c 4 写站点、两清零点每局初始化、反控 2/2 全 CONFIRMED；指出 0x4e6d20 为 VectorClass 基类析构而非第二容器，已采纳）、#1070 deepseek-v4.1-flash/audit R290_C_AUDIT 已回收（_r290c/AUDIT_REPORT.md 28 KB；P1/P2/P3/P5/P7 CONFIRMED，P4/P6 PARTIAL，0 条 REFUTED）。
- 四件套：R14_COMMON 2.358（CR 1081，LF 20171->20195）、台账 §1411（CR 337，LF 52032->52049）、LEAD_LOCK SN（CR 137，LF 12183->12206）、看板第 290 轮（CR 0）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- FACT_INDEX 升版：V646 -> V647 -> V648（两次订正后的终态）（F60 追加 R290 组：0xa80228 = DynamicVectorClass<HouseClass*> 直证 + 0x50c170 按名查索引 + HouseClass 名字字段 +0x15ff4 共 21 字节 + 0x68ace9 索引链 + 模式 4 分支方向订正）。新台账 541185 B / sha 660ae46a；facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；facts_floors.py exit 0（D0/D5/D6/D7/D8/D9/D10 全绿），check_disc.py exit 0（C19 660ae46a/541185/R17_R131_FACTINDEX_V648、C20 三路一致、C16 346 节全钉 unpinned 0）。顺带修复一处证据断链：缺文件 lead/next_re_20261117_r14/_cards/R282-C-AUDIT.md 自只读发布副本恢复（sha 594233a45898ab8c），D7 lost_items 43 / lost_uniq 16 复原。。跨家族审计 #1070 的两条 PARTIAL 已由主会话 _r290/m05_audit_recalc.py 15 项 PASS / 0 FAIL 复算采纳：① 0xa83d4c 写站点由「4 处且无其它形态」改为「直接 mov 4 处 + 经 0x6cf240 间接写 1 处」（0x67fa04 push 地址 → 0x6cf2a8 c7 07 00.. 写 0），另 0x67f802 / 0x67f9f3 为地址外传点；② +0x1ec 类归属判据由「所属函数首条 RTTI 立即数写」（可证伪地误判：0x4f54a0 首条是 0x4f54cf 的成员子对象 0x7ea5a4）改用「宽度冲突 + call [reg+0x1ec] 形态」，据此把 0x4f56e5 归属 HouseClass。审计另指 0x6877f9 / 0x6878ab 的 jg 上界有 +1 越界读风险，复算判不可触发；0xa8b238「0 处 ==0 比较」口径风险如实登记（16 处与 ebx、16 处与 ebp 等寄存器 RHS 比较），数字不改。因这两条订正，台账连升两版 V647 → V648（541185 B / sha 660ae46a），五处指针再次同步重钉并双门回归
- 未取得：① +0x1ec / +0x1ed 业务名；② 六处 +0x1ee 写者（0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0）类归属；③ 0x4752ad 用 -1 当移位位数是否有意；④ 0x4f54a0 构造体中 +0x1ec..+0x1ee 是否只作布尔。
- 下轮待办：R291 继续 gamemd.exe 静态本体取证：(1)【最高】HouseClass +0x1ec / +0x1ed 业务名（从 0x6880ad 置 1 与 0x6881b1 对后续 House 清 0 的分支条件反推，配 0x50b6f0 的 217 个消费点分类）；(2) 0x5f7090 / 0x5f8110 / 0x5f9070 / 0x611xx 四处 +0x1ec dword 写者与 byte 写者的语义分层；(3) 0x6f2cd5 的 +0x1ec dword 写（0x6f2b40 函数）是否 HouseClass 的 +0x1ec 跨类复用；(4) 0x4f54a0 构造体 1023 条中 +0x1ec..+0x1ee 三字节的写读全集；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支找自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。

## R291（2026-12-02）· HouseClass +0x1ED = PlayerControl（载入 0x500bdd / 存档 0x5012e1 双向闭环）+ 0xa8da74 = 133 字节场景房描述符向量（订正 R290 口径）+ 0x50b730 为 0x50b6f0 兄弟谓词（139 调用点）

- 开局问题：HouseClass +0x1EC / +0x1ED 的业务名（R290 结转）。判据：载入成员把字面量 PlayerControl 的布尔读直接存进 +0x1ED，且存档成员从同一字节写出同名键，则 +0x1ED = PlayerControl 落点。两条全命中。
- 载入侧 0x500b40（函数内 D:\ra2mdpost\House.CPP）：0x500bbe push 0x824e28 = PlayerControl → 0x500bcf push 节名 → 0x500bd6 call 0x5295f0（三参布尔读，缺省 0x500bbc push 0）→ 0x500bdb test al,al → 0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al。同函数键→字段：TechLevel 0x500b95 → 0x500bae [ebx+0x1d4]；Credits 0x500ba6 → 0x500bd0 [ebx+0x1dc]（×100 经 0x500bb9/0x500bc5 lea + 0x500bcc shl edx,2）。
- 存档侧 0x501210（132 条，唯一调用者 0x5011f3）：九键 Country/TechLevel/Credits/IQ/Edge/PlayerControl/Color/Allies/UIName。PlayerControl 行 0x5012e1 8a 83 ed 01 00 00 mov al,[ebx+0x1ed] → 0x5012ec push 0x824e28 → 0x5012f4 call 0x529560（三参布尔写）。全语料 push 0x824e28 仅 0x500bbe 与 0x5012ec 两处 ⇒ 双向闭环。
- +0x1ED 五写站点全 byte：0x4f56eb ctor 清 / 0x500bdd INI 载入 / 0x50a5fb 清 / 0x68810f 建屋循环 1 强制置 1 / 0x68ad18 对 [0xa83d4c] 强制置 1。⇒ 权威初值来自 INI，建屋后被强制置 1，运行期语义收敛为「本局玩家控制房」。
- +0x1EC：6 byte（0x4f56e5 / 0x50a5f4 / 0x64c9f4 / 0x6880ad / 0x6881b1 / 0x68ad0c）+ 7 dword（0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5）。7 处 dword 全落非 HouseClass 函数（0x665650 分配 0x18c0 而非 0x160b8、字段到 0x18b8、无 +0x15ff4）⇒ 跨类偏移复用。
- 0x50a5c0 = 转电脑控制：读两标志 → 0x50a5f4 / 0x50a5fb 双清零 → 0x50a628 push 0x824fd8 字面量 Computer → 0x50a62e call 0x7c91d0 改房名。唯一调用者 0x5f031a（0x5f0180，含 NullDlg.CPP 字面量），紧随 0x5f02f8 的 0xa8da84 递减与数组左移 ⇒ 双清零是「把该房从玩家侧摘除」。
- 0x50b730（139 直接调用点）是 0x50b6f0（217）的兄弟谓词：模式非 0 时 0x50b73d jne 0x50b752 裸 ret，直接返回 byte[ecx+0x1ec] 本身；模式 0 时返回 (1ec||1ed) 布尔。体内 0 处 [0xa83d4c]，与 0x50b6f0 的指针同一性分支语义不同。
- 订正 R290：0xa8da74 是 133 字节场景房描述符向量（Items 0xa8da78 / Capacity 0xa8da7c / Count 0xa8da84 / Growth 0xa8da88）。插入 0x5b70ac push 0x85 → 0x5b70bb call 0x7c8e17 → 0x5b70e0 call 0x735060（0xa8b380 转宽名）→ 0x5b70ea [esi+0x4b]=[0xa8b3ac] → 0x5b70f3 [esi+0x53]=[0xa8b394] → 0x5b70f6 [esi+0x73]=-1 → 0x5b7130 call [edx+8] → 0x5b7140 Count++ → 0x5b714c [ecx+eax*4]=esi；析构 0x5c6120 逐元素 0x5c6134 call 0x7c8b3d。建屋循环 1 遍历它：0x687f2d cmp [ecx+0x4b],-3 筛项、0x687f81 cmp [ebx+0x53],edx 取 +0x53 最小者（不是取第 0 项）、0x687fb4 读 +0x4b → 0x687fbd 查 HouseType 表 0xa83c9c（仅 2 写站点 0x4e6fe7/0x4e7047）→ 0x687fc3 call 0x4f54a0 构造 → 0x6880ad +0x1ec=1 → 0x688094 lea [ebp+0x1602a] + 0x68809c call 0x7ca422 拷名。HouseClass 名册仍是 0xa80228（R290 直证不变）。
- 循环 2 终止（采纳审计订正）：0x688161 jge / 0x68816c je / 0x688175 je 三条落点 0x6882c2 是回边前缀（0x6882c2 add ebx,4 / 0x6882c5 cmp ebx,0xa8b2bc / 0x6882cb jl 0x68815d），上界是常量 8 槽，计数 0xa8b274 只决定空转次数。
- 复算：m14_verify 19 PASS/1 FAIL（FAIL 为本方判据写错，改 call 锚定口径后 m35_keys 5/0）、m21_census 逐站宽度归属、m27_audit_recalc 13/0、m34_final 17/0、m43_final2 13/1（FAIL 亦本方判据错，由此发现存档侧第二处 push 0x824e28）、m42/m44/m45/m46 存档侧 4/0。反控四条全过（0x50b6f0 体内不含 0xa8da78 / +0x1ef 不误命中 / +0x1ed 零 dword 写 / 0x5295f0 有 651 调用点）。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。
- 子代理：#1073 hy4flash-free/exec R291_B_1EC_LOOPS（P1/P2/P3/P5 CONFIRMED、P4 PARTIAL）、#1072 hy4flash-free/exec R291_A_PLAYERCONTROL（预算内仅 a_probe.py，无报告，命题由主会话自证）、#1074 deepseek-v4.1-flash/audit R291_C_AUDIT（P1/P4 CONFIRMED、P2/P3 PARTIAL，两条订正已复算采纳）。三卡无 OVERTIME。
- 四件套：R14_COMMON 2.359（CR 1081，LF 20195->20221）、台账 §1412（CR 337，LF 52049->52075）、LEAD_LOCK SO（CR 137，LF 12206->12232）、看板第 291 轮（CR 0）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 未取得：① +0x1EC 业务名（已排除「场景房标记」，需 0x68ad0c / 0x64c9f4 上下文）；② 0x1ee 六写者类归属；③ 133 字节描述符完整字段表（现仅 +0x00 宽名 / +0x28 子对象 / +0x4b / +0x53 / +0x73）；④ 0x4752ad 用 -1 当移位位数是否有意。
- 下轮待办：R292 gamemd.exe 静态本体：(1)【最高】0x52d9a0（0x48cfaa call，模式全局 0xa8b238 的分发器）与 0x52d159/0x52d195 的每局初始化序列，把模式值 0/3/4/5 与战役/遭遇战/联机三态对应起来；(2) 0x68ad0c 与 0x64c9f4 的调用上下文（前者在 0x689e90 读 Header/StartX/StartY 之后，后者在 0x64c380 的事件回放里），据此给 +0x1EC 定名；(3) 133 字节描述符 0x85 对象的完整字段表（0x4b 之后的 +0x53 / +0x73 语义、+0x28 子对象类型）；(4) 0x735060 宽名转换与 0xa8b380 / 0xa8b394 / 0xa8b3ac 三全局的写入侧；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。

## R292（2026-12-02）· 全局模式 0xa8b238 = Init.CPP 每局阶段状态量（0x52d9a0 真边界 0x11b7，订正 R291 的 0x52f3f0）+ 19 项相位表 0x52eb58 全解 + 三态字面量锚定 + 0x828140 = 人类玩家数 + 审计 #1078 十三条采纳

- 边界订正：`sub esp,0x110` 在 0x52d000..0x530000 唯一（0x52d9a0）；4 处配对 `add esp,0x110`（0x52e810/0x52e858/0x52e871/0x52eb51）全在体内；0x52eb57 ret；0x52eb58 起 5 张跳转表（19+6+5+5+5 dwords）160 字节；0x52ebf9..0x52ebff 七条 nop；0x52ec00 另一函数。⇒ 0x52d9a0..0x52eb57，0x11b7 字节，1148 条。反控：5 表 40 dword 去重 33 目标零落入表区间，函数内条件跳转目标亦零落入。
- 0xa8b238 写站点 30（5 立即数 + 25 寄存器，16 在体内）。立即数 0x52dd61<-4 / 0x52dd7f<-3 / 0x52e10f<-5 / 0x52e3c6<-3 / 0x5efdc3<-0。寄存器来源全回溯为 0（ebx 体内四处 `xor ebx,ebx`、edi 0x52e24a 后归零、ebp 在 0x77b2a0 内三处 `xor ebp,ebp`）⇒ 值集 {0,1,2,3,4,5}，无负值与 6。订正旧口径：16 处 `cmp [0xa8b238],ebp` 的 ebp 实测为 0，不是 -1。
- 相位表：0x52dcd5 `lea eax,[esi+1]` / 0x52dcd8 `cmp eax,0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4+0x52eb58]`。idx3(esi=2)→0x52dd57 置 mode=4 且 ecx=2；idx4(esi=3)→0x52dd75 置 mode=3 且 ecx=1；idx12(esi=11)→0x52e10f 置 mode=5；idx17/18 共享 0x52e119。二次 0x52e161 `jmp [eax*4+0x52eba4]`（6 项 mode0..5）；三次 0x52e356 `jmp [eax*4+0x52ebd0]`（5 项 mode1..5）。
- 三态锚定：1 = 单人战役（0x5f0040/0x5f0690/0x5f0d60，NullDlg.CPP，5 站点）；2 = 联机/互联网（唯一 0x48cfdc 在 0x48ccc0，Conquer.CPP）；3 = 遭遇战单机（0x540075/0x68614c/0x693c1e，Scenario.CPP）；4 = 战役进行中（117 站点 / 69 函数最广，CampScor.cpp + Scenario.CPP）；5 = 联机局内（0x5d614f/0x67e3bd/0x67f72e/0x687b18，无 Init.cpp 类字面量）；0 = 空/未选，无立即数比较站点。体内字面量 INTRO×4、Loaded recording values for scenario : %s×2、Init.cpp - GAME_INTERNET、Return from WOL to play a %d player game、About to load a %d player game、Init.CPP×4；0x52e2cb 与 0x52e63b 读 0xa8da84 作玩家数。
- 0x53f1f0 = 人类玩家数唯一写者（`mov [0x828140],ecx` / ret），唯一两个调用点 0x52dd6b(ecx=2, mode4)、0x52dd89(ecx=1, mode3) ⇒ 战役 2 人、遭遇战单机 1 人。消费 ==1 五处（0x53ecfe/0x53ed3a/0x53ed7a/0x53ee05/0x53f108）、==2 两处（0x53ee7a/0x53ef6a）、0x53f200 直接 `cmp [0x828140],2`，无 ==3。宽度语义 0x53ecf8..0x53ed19：人数 1 用 dword 键，否则 word 键。
- 0x53ecb0 定性订正为通用十字节 0xFF 填充器（13 条 10×`mov byte [eax+k],cl`；64 调用点仅 31 处带 `lea ecx,[reg+0x28]`）；0x85 类指纹（push 0x85 后 0x40 字节内 lea+call）29/30 命中，唯一 0x5bacc0 其后写 `[ecx+0x1254]`。
- 跨家族审计 #1078（deepseek 只读）13 条：A1/A2/A3/A5/B1/B4/B5 CONFIRMED、A4/A6/B2/B3 PARTIAL、B6 REJECTED；m11_audit_recalc 18 PASS / 0 FAIL 全部复算采纳。A4 补 0x64c9c3 `test [0xa8d5f8],2` 门控；A6 订正 92 = mov 83 + cmp 9、68 = call 穿越 60 + mov 8（60 条非字段读）；B6 推翻 —— 0x85 字段至少到 +0x84（漏 +0x48/+0x49 byte 五站点全落 0x5c3ec0；+0x7f 为判空指针 0x5dcfa2 `mov edx,[eax+0x7f]` + `test edx,edx` + 0x831288 netdlg2.cpp / 0x831460 GUI:HostNoMap + call 0x734e60；+0x7c/+0x84 各一处虚调用 0x78a3f6 / 0x7a5457）；B3 补 +0x4b 全语料 30 写站点；B5 补 +0x73 三处立即数插入；B2 削弱（同族 0x5e1360 有 12 字节写回）。
- 复算：m01 16/5（5 FAIL 为本方判据写错，改正后全绿）、m02 16/0、m03 21/0、m04 19/2（A 报告口径不严谨）、m05 9/0、m06 22/0、m07 9/0、m08 18/0、m09 17/0、m10 27/0、m11 18/0；反控全过。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。
- 子代理：#1076 hy4flash-free/exec R292-A-1EC-NAME 交付 A_REPORT.md、#1077 hy4flash-free/exec R292-B-DESC85 交付 B_REPORT.md、#1078 deepseek-v4.1-flash/audit R292-C-AUDIT 交付 C_AUDIT.md。三卡无 OVERTIME。
- FACT_INDEX 连升 V649→V650→V651（552522 B / sha 08093277），facts_floors 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 08093277/552522/V651、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 0454c11d）、gate_runner exit 0（G1/G2/G3 全 ok）。
- 四件套：R14_COMMON 2.360（CR 1081，LF 20221->20245）、台账 §1413（CR 337，LF 52075->52093）、LEAD_LOCK SP（CR 137，LF 12232->12254）、看板第 292 轮（CR 0，188->204）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 未取得：① mode5 精确业务名；② mode3/mode4 的 1 人 vs 2 人直接证据（现为间接：0x53f1f0 的 ecx 取值与 CampScor.cpp 宿主归属）；③ 0xa8b238 初值来源（全语料无负值写入，静态不可区分）；④ 0x828140 是「人类玩家数」还是「非电脑玩家数」需动态验证；⑤ 0x85 描述符 +0x48/+0x49/+0x7f/+0x7c/+0x84 业务名。
- 下轮待办：R293 gamemd.exe 静态本体：(1)【最高】0x5ef240（读档失败回退 mode=0 的宿主）与 0x67e440（`call 0x6812d0` 返回值直写 mode）两条写路径，把 mode 的「谁改」与「谁读」分开；(2) mode5 的四处落点 0x5d6130/0x67d300/0x67e730/0x686b20 的调用上下文与字面量，定其业务名；(3) 0x85 描述符 +0x48/+0x49 byte 与 +0x7f/+0x7c/+0x84 指针的读写站点评级，补全字段表；(4) 0x52eb58 相位表中 idx5..8 与 idx14..16 六个未定性落点的字面量；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。

## R293（2026-12-02）· 0xa8b238 定名 = 存档属性 GameType（+0x3F0 双向等价）+ 0x83D658 属性名表 13 项全解 + 载入器 0x681840 id→字段三组映射 + 0x682570 edi 间接写 + 载入/保存往返闭环

- 本轮追问：0xa8b238 的初值是每局现算还是从存档恢复。区分观察：若来自存档，必存在「存储 → 对象字段 → 全局」写路径且保存时以同 id 写回。
- 定名链三条：① 属性名表 0x83D658 共 13 项，id 0x66 → 0x83D6C0 的 UTF-16 串 GameType（同行 0x64 Scenario Number / 0x65 Campaign / 0x9 Version / 0x10 Internal Version / 0xc Start Time / 0xd Last Save Time / 0xa Play Time / 0x12 Executable Name / 0x4,0x8 Player Name,2 / 0x2 Scenario Description / 0x3 Player House）；表 13×8=104 字节，0x83D658+104=0x83D6C0 恰为字符串区起点；查找器 0x683000 线性扫描止于 0x83D6C0。② 载入器 0x681840 三组平行映射：0x64→[ebx+0x18C]、0x65→[ebx+0x188]、0x66→[ebx+0x3F0]（0x681B70/0x681B77/0x681B7C；另一变长路径 0x682103/0x68210C/0x68210F call 0x6824B0）。③ 0x682570 经 edi 间接写（0x682579 edi=[esp+0x2C] / 0x68258A mov [edi],0 / 0x6825F4 call [ecx+0xC] Read / 0x682621 mov [edi],edx）—— 本轮关键漏判点。
- 往返闭环：载入 0x67E440 顺序为 0x67E461 call 0x680FF0（构造清 +0x3F0）→ 0x67E4CA call 0x681840（写 +0x3F0）→ 0x67E4E3 getter → 0x67E4E8 mov [0xa8b238],eax；保存 0x67CEF0：0x67CFF8 读 mode → 0x67D005 push → 0x67D006 call 0x6812C0（setter，唯一调用点）；序列化 0x6812E0 在 0x68158D/0x681598 与 0x6817FB/0x681804 以 id 0x66 写出 [esi+0x3F0]。
- 推翻执行卡 A 的 L2（「0x67E4E8 只是构造零填的读回」）：A 未发现 0x682570 的 edi 间接写，且漏看 0x67E4CA 先于 0x67E4E3；L1 成立。m11_adjudicate 15 PASS / 0 FAIL。
- 类归属不断言：另 4 处 +0x3F0 写 0x6F2F7F/0x6F4393/0x6FF0F8/0x711DF8 的宿主同触 +0x3D8..+0x3FC 字段族（0x6F2B40 无块拷贝、非拷贝构造），字段族判据无区分力，记为「同族布局的更大对象」。
- insn.tsv 失步订正：0x680FF9 起 c7 80 … 被解成 .byte 序列；objdump 真值 `mov DWORD PTR [eax+0x188],0xFFFFFFFF`。全语料失步 15 段 / 37 行（长度仅 2..4），反控确认 30 个 mode 写站点与全部 0x3F0 引用无一落入失步区。
- 旁证：0x43E174 mov eax,[ebp+0x3F0] / test / je / fld [ebp+0x3EC] ⇒ +0x3F0 以 0 作「无」，与 mode0「空/未选」一致；0x559F9F（宿主 0x559ED0，115 条，唯一字面量 SAVEGAME.NET；0x559F60 是宿主内的一条 call 指令而非函数入口）把三个属性成组写入 [ebp+0x120]/[ebp+0x1A8]/[ebp+0x1B8]。
- 复算：m10_recalc 23 PASS / 0 FAIL、m11_adjudicate 15 PASS / 0 FAIL；反控全过。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、objdump 仅两个 <=360 字节窗口、无孤儿进程。
- 子代理：#1080 hy4flash-free/exec R293-A-MODE-SRC 交付 A_REPORT.md（结论 L2，本轮被推翻）、#1081 hy4flash-free/exec R293-B-NULLDLG 交付 B_REPORT.md（真宿主 0x5EF4E0、0xa8db30 4 写点）、#1082 deepseek-v4.1-flash/audit R293-C-AUDIT 交付 C_AUDIT.md。
- FACT_INDEX 升 V651→V652（556658 B / sha a4a37190），facts_floors 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 a4a37190/556658/V652、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 296395a0）、gate_runner exit 0（G1/G2/G3 全 ok）。
- 未取得：① GameType 0..5 逐值业务名；② 0x67FD60 第二条载入路径的调用者；③ 序列化器两条写出分支（0x682B80 vs 0x682A90）的选择条件。

## R293 续（2026-12-02）· LoadOptionsClass 定名（RTTI 逐跳）+ 载入器「主+回退」订正 + 审计 #1082 十三条全部复算

- 本轮追问：0xa8b238 的 GameType 值由哪层代码驱动。区分观察：若消费方是虚函数则没有直接调用者，只能从 .rdata 函数指针表反查 —— 沿 call 边追溯断链正好指向虚分派。
- RTTI 实证：虚表 0x7ed2e4，-1 槽 0x7ed2e0=COL 0x8053b8；TypeDescriptor 0x829e80 名字 ".?AVLoadOptionsClass@@"；CHD=[0,0,1,0x8053a0]、BCD=[0x829e80,0,0,-1,0,0] ⇒ 单继承无基类。
- 槽位语义：slot1 0x559d60（0x559dc5 call 0x67e440 LOADING GAME）、slot2 0x559e40（0x559e85 call 0x67cef0 SAVING GAME）、slot4 0x559ed0（0x559f22 call 0x67fd20 → 0x67fd84 call 0x681840，字面量 SAVEGAME.NET，不写 mode）、slot5/6/7 字面量 LoadDlg.CPP、slot3 0x559eb0 是唯一有调用者（0x597d55）的槽。
- 断链原因：slot1/slot2/slot4 的 callers 集合全空（纯虚分派），三个地址作为 4 字节常量在全镜像各只出现 1 次（即各自虚表槽）。
- 载入器两路径订正：0x681b83 test / 0x681b85 jge 0x682132 ⇒ 0x682570 成功即跳过 0x682103/0x6824b0。两路径是「主（0x682615 cmp WORD [esp+0x10],3 类型门）+ 回退（push 0/push 4/push edi/call [edx+0xc] 直读）」，不是顺序两写。原 A 卡与审计都说反了。
- 审计 #1082（deepseek 只读）13 条：A1/A4/A5/A6/B2/B4/B5 CONFIRMED；A2/B1/B6 PARTIAL；A3/B3 REJECTED。m15_audit_fix 16 PASS / 0 FAIL 全部复算，采纳三点：A3 补 0x682615 类型门与 0x6824b0 直读路径；B1 订正 0x5efed6 是 pop esi 不是 ret、失败 stub 0x5efed6..0x5efee0 有体内入边（严格函数体 [0x5ef4e0,0x5efee0] 共 712 条）；B4 订正「edi 恒为 0」的理由（区间内有 5 处 edi 定义，但分支 C 内无重定义，结论仍成立）。
- 本方自查两处错：① m11_adjudicate 原有 2 条空断言（chk 传 True），已全部改写为实算判据，现 19 PASS / 0 FAIL；② 此前「181 处 cmp」口径错 —— 立即数形式 130 + 寄存器形式 50 = 180，第 181 条是 [ecx+0xa8b238]（不同寻址）。
- 另全文改正：0x559f60 此前误标为「SUN.EXE 相关宿主」，实为 0x559ed0 内的一条 call 0x6810c0 指令；SUN.EXE 字面量全语料只在 0x67cfee（保存侧）引用一次。
- 复算合计 129 PASS / 0 FAIL：m10 23 + m11 19 + m12 53 + m13 8 + m14 10 + m15 16。反控全过。基座 gamemd.exe sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，objdump 仅 0x680ff0..0x681051（97 B）窗口，未对 .text 开 detail，无孤儿进程。
- 子代理：#1080 hy4flash-free/exec R293-A-MODE-SRC（52 轮，交付 A_REPORT.md，结论 L2 被推翻）、#1081 hy4flash-free/exec R293-B-NULLDLG（34 轮，交付 B_REPORT.md，结论部分订正）、#1082 deepseek-v4.1-flash/audit R293-C-AUDIT（521 行，13 条裁决）。
- 未取得：① GameType 0..5 逐值业务名；② LoadOptionsClass 其余槽（slot0/slot3/slot5/slot6/slot7）业务名与对象完整布局；③ 0x67fd20（SAVEGAME.NET）路径载入后为何不写 mode。

## R294（2026-12-02）· 0xa8b238 订正为「单例对象基址」：27 个成员方法实证 + GameType = +0x00 + 对象下界 0x30DC + LoadOptionsClass 补第 9 槽

- 本轮追问：0xa8b238 是标量全局还是对象基址。区分观察：this 调用形态（mov ecx,0xa8b238 后紧跟 call，且被调方法体内出现 [ecx+k]）只在该假设下存在；标量假设只需 [0xa8b238] 直接读写。
- 判定对象基址：mov ecx,0xa8b238 共 219 处，217 处后 1..7 条内紧跟 call，被调方法去重 27 个；反控 mov ecx,0xa8b237 计数 0。
- GameType = +0x00：ecx 未重定义前 [ecx] 访问恰 2 站 —— 0x69b173（宿主 0x69b170，mov eax,[ecx] / cmp eax,4；唯一调用者 0x684b53，且 0x684b45 先 mov eax,[0xa8b238] / cmp eax,ebp 命中才 mov ecx,0xa8b238 进入）与 0x69bae2（宿主 0x69bab0，cmp dword ptr [ecx],0）。
- 字段偏移并集 11 项：0x00 / 0x15c / 0x160 / 0x174 / 0x178 / 0x688 / 0x2840 / 0x284c / 0x292c / 0x3074 / 0x30d8 ⇒ 对象下界 0x30dc 字节；负偏移访问 0 ⇒ 0xa8b238 是对象起点。
- direct-global 重合佐证 6 项：+0x15c→0xa8b394（直引 55）、+0x160→0xa8b398（1）、+0x174→0xa8b3ac（23）、+0x2840→0xa8da78（362）、+0x284c→0xa8da84（356）、+0x3074→0xa8e2ac（9）；反控同尺寸非对象窗口 0x812000..0x81a000 重合 0。+0x30d8→0xa8e310 直引 0 ⇒ 该字段只有 this 口径可见。
- 地址不逃逸：push 0xa8b238 计数 0、lea 含之计数 0 ⇒ 单例只以「立即数基址 + ecx」使用，从不作指针参数传入，也不被存入别的对象。
- 0xa8b230 是独立指针槽：1293 处引用全为 mov（1284 为 mov reg,[0xa8b230]）；27 个 this 方法内 10 处从它取对象指针（ecx 4 / eax 6）⇒ 指向另一对象，与本单例不同一。
- LoadOptionsClass 虚表实为 9 槽（R293 记 8）：0x7ed2e4 = [0x55a0d0, 0x559d60, 0x559e40, 0x559eb0, 0x559ed0, 0x55a050, 0x55a070, 0x55a090, 0x55a0b0]；0x7ed308 = 0x805370 是下一张表的 COL（CHD 类名 .?AV?$DynamicVectorClass@PAVFileEntryClass@@@@），据此定槽数恰 9。后四槽为 4 个 6 条同构 stub（行号 0x4c0 / 0x4c6 / 0x4cc / 0x4d2；消息 GUI:LoadMissionMenu / SaveMissionMenu / DeleteMissionMenu / TXT_GAME_WAS_SAVED）。
- 比较口径补充（R293 未计）：除 cmp [0xa8b238],IMM 130（分布 {1:5,2:1,3:3,4:117,5:4}）与 cmp [0xa8b238],reg 50 外，另有 mov reg,[0xa8b238] 后 1..4 条内 cmp reg,IMM **213**（{1:10,2:8,3:60,4:92,5:43}）；两类合计 343，值域并集 {1,2,3,4,5}，**无与立即数 0 的比较**；30 个写站点中 1 处写 0（0x5efdc3）⇒ 值 0 = 未设置/空（仅写侧证据）。
- 写站点归属：30 处 / 29 宿主 —— Init.CPP 相位机 0x52d9a0..0x52e816 内 16 处（立即数 0x52dd61 得 4、0x52dd7f 得 3、0x52e10f 得 5、0x52e3c6 得 3）；NullDlg.CPP 簇 0x5ef6ac..0x5efde3 内 8 处（唯一立即数 0x5efdc3 得 0）；载入路径 0x67e4be 经 getter 0x6812d0 读 [obj+0x3f0]；0x48cf45 / 0x77b532 / 0x77b562 / 0x77b585 / 0x77b5c9 五处寄存器写。
- R293 口径复核：cmp [0xa8b238],imm=130、cmp [0xa8b238],reg=50、立即数分布 {1:5,2:1,3:3,4:117,5:4} 三项本轮全部逐位复现。
- 工具陷阱（已定量）：fbody_tbl 把尾调用 jmp 0x407150 并入本函数体（0x407150 = mov eax,[ecx] / or al,1 / shl edx,0x10 / mov [ecx],eax / mov [ecx+8],edx / ret；全镜像 32 处 jmp 进入、0 处 call 进入），使 0x69bab0 的 [ecx] 站点误算为 3；加「地址落 [entry-0x100, entry+0x2000]」过滤后恢复 2。
- objdump 复核 0x55dda4..0x55ddc8 真字节 83 f8 03 / 74 05 / 83 f8 04 / 75 54 与 insn.tsv 一致；该 3/4 分支真宿主为 0x55d878（0x55d877 ret 后起，470 条，止 0x55dedb；无 call 调用者、无 4 字节常量引用、不在虚表中，0x55d5b6 / 0x55d7ce / 0x55d82e 三处 in-function 跳转进入）⇒ 函数内部块，执行卡 A 记为 0x55dacb 有误。
- 复算：m31_recalc 30/0 + m32_recalc_fix 13/0 + m35_final_recalc 8/0 = **51 PASS / 0 FAIL**；m31+m32 共 8 条中途 FAIL 全为本方判据写错（口径 5、RTTI 字段偏移 2、stub 断言形式 1），已逐条改写后转绿。反控全过。基座 gamemd.exe sha256 73201cc0...f67476、insn.tsv 1392706 行；只读 insn.tsv，objdump 仅两个不超过 0x2c 字节窗口，未对 .text 开 detail，无孤儿进程。
- 子代理：#1086 hy4flash-free/exec R294-A-GAMETYPE-VALUES（19 轮 / 4.63 min，交付 A_REPORT.md 与 a_probe.py / a_verify.py，10/0 自测）；主会话复算推翻其宿主地址 0x55dacb（真宿主 0x55d878 内部块）；#1084 hy4flash-free/exec R294-B-OBJ-LAYOUT 状态 cancelled，num_turns=0，[OVERTIME 实测 38.42' vs 预算 6.0']，无任何交付物（B 卡工作由主会话自行完成）。
- FACT_INDEX 升 V653→V654（566686 B / sha 116dc637），facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256（f6987666）、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉。三闸门 exit 0：check_disc（C19 116dc637/566686/V654、C20 三路一致）、facts_floors（D0..D10 全绿，master f6987666）、gate_runner（G1/G2/G3 全 ok）。
- 四件套：R14_COMMON 2.363（CR 1081，LF 20292→20311）、台账 §1416（CR 337，LF 52146→52166）、LEAD_LOCK SS（CR 137，LF 12259→12261）、看板第 294 轮（CR 0，232→249）。
- 未取得：① 27 个方法中仅 2 个触碰 +0x00，其余 10 个非零字段（0x15c/0x160/0x174/0x178/0x688/0x2840/0x284c/0x292c/0x3074/0x30d8）语义未定；② 对象真实 sizeof 未定（只证下界 0x30dc）；③ 0xa8b230 指向对象与本单例的成员关系方向未定；④ GameType 值 0 只有写侧证据、无比较侧消费。

## R291（2026-12-02）· GameMode 整数闭环：单例 +0x04 与 MGM 容器 7 槽／RTTI 订正
- 问题与判据：承接 R294 单例 GameType=+0x00，追问 [MultiPlayer] GameMode 落点。E1 落对象 +0x04 且由 DynamicVectorClass<MultiplayerGameMode> 消费 vs E2 仅 INI 参数；判据为 push 0x83efd0/0x82642c 后整数读写入 [ebp+4] 且 ebp=ecx=this。两条命中 E1。
- 字面量闭包：0x83efd0 引用 6 处全 push（0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b）；反控 0x83efd1 / 0x83efcf = 0；call 相对位移 0x43b09d / 0x5ca3fd 排除。
- 落点链：0x6980cc mov ebp,ecx；0x698413/0x698418 压 GameMode/MultiPlayer；0x69840b push 1 缺省；0x698422 call 0x5276d0；0x698429 call 0x5d5f30；0x698430/0x69843a mov [ebp+4],eax = 单例 +0x04（新偏移）。A 卡「栈上临时」表述由主会话 objdump 真字节订正。
- RTTI 订正：vtable 0x7eed20 的 -1 槽 0x7eed1c = 0x806f28 是 CHD 指针（非 COL）；真 CHD 0x806f18 = [0,0,2,0x806f08]，BCA 两项为 DynamicVectorClass<MultiplayerGameMode> / VectorClass<MultiplayerGameMode>；真 COL 0x806f28 = [0,0,0,0x8307f0,0x806f18]。
- 虚表 7 槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；0x806f58 是下一张表 COL；反控 0x7ee390 = VectorClass<PAUNodeNameType>。0x5d5f30 调用者 16 / 0x5d5e10 调用者 15。
- 字段 +0x28 读侧闭合（cmp [eax+0x28],ecx；0x697f10 回写 GameMode INI），但静态 INI→+0x28 写桥不足，明确记为未取得。
- 子代理：#1092 hy4flash-free/exec R291-A-GAMEMODE-LIT（A_REPORT.md 13/0）、#1093 hy4flash-free/exec R291-B-MGM-VTABLE（B_REPORT.md 14/0）、#1094 deepseek-v4.1-flash/audit R291-C-AUDIT（回收中，结论以主会话复算为准）。
- 证据 _r291/EVIDENCE_R291B.md；objdump 三窗口合计 190 字节；未开 detail、无孤儿进程；三闸门收口前 exit 0。

- 同轮审计补订（#1094，35 轮 / 21.88 分 / [OVERTIME]，截断于命题 3）：撤回「vtable[-1]=CHD 指针」与「GameMode 整数直接落 +0x04」两处措辞。复算确认 0x806f28 是标准 COL（+0xc TD 0x8307f0、+0x10 CHD 0x806f18）、0x7eed1c 指向该 COL；0x698430/0x69843a 存的是 0x5d5f30/0x5d5e10 查得的 MultiplayerGameMode*，整数只作查找键（0xa8b23c 174 引用 / 140 处 mov ecx / 34+33 处读 [ecx]；四个 0x6980c0 调用点均先 mov ecx,0xa8b238）。净结论：单例 +0x04 = GameMode 查表指针，E1 修正版成立、E2 排除；虚表 7 槽与下一表 COL 0x806f58 边界不变。审计结论 1-3 条由主会话逐条复算采纳，4-7 条因截断未交付。
## R295（2026-12-02）· MultiplayerGameMode +0x28 可证写站点 0（非栈写 367 为未定型上界）+ GameMode 五宿主不同源（仅 0x697f10 有查表链）+ 审计 #1098
- 开局问题：+0x28 有无可证静态写站点？另五处 GameMode 字面量宿主是否走同一单例/查表链？判据为写类助记符加元素指针可证、宿主四列取证（函数边界/ecx 来源/查表链/调用者）。
- A 卡 #1096 hy4flash-free/exec 30/80 轮：cardA.py/cardA.txt；全语料 +0x28 写类 2385（非栈 367）、读源 3628、cmp 97、lea 1203；0x5d5f30/0x5d5e10 体内写 0；容器 0xabfda0 Items 0xabfda4/Count 0xabfdb0/Capacity 0xabfdb4，82 处写全落 header、7 槽操作函数体非栈 +0x28 写 0；16 调用者 ecx 最近来源 [0xa8b250]=5/[0xa8b23c]=0/其它=11；裁决 H2（无可证写站点，不断言必然无写）。
- B 卡 #1097 hy4flash-free/exec 27/80 轮：cardB.py/cardB.txt；五宿主 0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 不同源；仅 0x697f10 有 call 0x5d5e10 且 ecx 来自外部 ebx=[esp+0x1c]；0x6991b1 走 0x6991bb ecx=0x8870c0 + 0x6991c0 call 0x5275c0 不经查表；裁决 H2。
- 主会话复算：#1096/#1097 核心断言 22/22 PASS；字节 394828/8b4028/8b4604/8b4828/b9c0708800/e8fbe3e8ff；GameMode 字面量 6、反控 0；call 0x5d5f30=16、0x5d5e10=15；insn.tsv 3677ef4c，gamemd.exe 73201cc0。证据 _r295/EVIDENCE_R295.md。审计 #1098 deepseek/audit 回收中，结论以主会话复算为准。
- 四件套与归档：R14_COMMON 2.365（CR 1081）、台账 §1418（CR 337）、LEAD_LOCK VV（CR 137）、看板本轮（CR 0）；开BOARD_ARCHIVE 追加最早两段（R288/R289，37 行），看板 265→228，归档 CR 2952 未变；四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 下轮待办：继续静态本体——① 对 367 条非栈 +0x28 写按调用图/对象工厂缩小类型归属，优先查 0xabfda0 容器元素构造路径与 7 槽函数直接调用者；② 五宿主语义类名从 RTTI/字面量旁证定名；③ 次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行；④ 台账 F24/F29 正文精度跨家族审计。禁止元审计待办。

## R296 (2026-12-02) · 静态本体：367 条 +0x28 非栈写仍无类型归属，五宿主部分定名

#1100 hy4flash-free/exec 16/80 轮 H2，#1101 hy4flash-free/exec 11/80 轮 H1（降级表述），#1102 deepseek/audit 27/50 轮 [OVERTIME] 交付，复算采纳 6/35 单位订正、16 条缩放变址订正与 1+1 假阳性订正。主会话双卡复算 2385/367/2018；CCFileClass 六槽为 vfuncs 归属而非逐槽函数名。证据 _r296/EVIDENCE_R296.md。

## R297 (2026-12-02) · 静态本体：0xabfda0 元素构造链首次定位，+0x28 写站点仍为 0

#1104 hy4flash-free/exec 33/80 轮 [OVERTIME]，#1105 hy4flash-free/exec 35/80 轮，#1106 deepseek/audit 后台回收中。首次静态证明容器元素构造链：0x5d79d0 间接 call → 0x5d7b4d mov [eax],edx → 0x5d7c10 mov [eax+esi*4+4],edx → 0x5d7c14 inc Count，对象初始化 0x5d86d0 写 vtable 0x7eed40 + Items/Count/Capacity + allocator thunk；45 处容器头写。但 +0x28 仍只有读/比较，写站点 0，裁决 H2_by_strict_criterion。七槽函数直接调用者 0、无唯一语义，H2。主会话复算 98/6/0/0、虚表全槽、链指令原文全 PASS；insn.tsv 3677ef4c，gamemd.exe 73201cc0。证据 _r297/EVIDENCE_R297.md。

## R298 (2026-12-02) · 静态本体：call [edx+4] 来源 H2 与 slot1 定名 operator==

卡1108 hy4flash-free/exec 14/80 轮、卡1109 hy4flash-free/exec 14/80 轮均无 OVERTIME，卡1110 deepseek/audit 回收中。0x5d79d0 的 edx 静态不可收敛到唯一虚表对象，[edx+4] 不可解析为唯一函数（已排除函数内虚表直赋 edx，函数内 mov edi,0x7eed20 与 edx 不同源）。虚表 0x7eed20 slot1 0x5d8550 定名为 DynamicVectorClass 相等比较 operator==（ret 4，两 ret 出口，无 call/无 +0x28/无 allocator 命中），R297 以来七槽首次确定函数体语义，独立排除 slot1 是元素工厂。主会话复算语料 3677ef4c/exe 73201cc0/sym 4446f4f6，PE 小窗口逐条一致，订正 edx 写口径 18、函数边界 0x5d7590/472、B 卡首 ret 漏 false 分支，均不影响裁决。证据 _r291/r291b/EVIDENCE_R291B.md。未取得：+0x28 写站点、间接调用目标、31 调用者子系统名。

补订：卡1110 deepseek/audit 20/50 轮 [OVERTIME] P6 截断，主会话复算采纳四点（A卡T5指标口径、T3栈槽链假失败可补证、B卡边界31条、LCS为固定序言样板），H2 与 operator== 裁决不变；证据 _r291/r291b/EVIDENCE_R291B.md 已补订。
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
