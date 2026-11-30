## 🟢 R17 第 237 轮（2026-11-30）· 对象布局偏移图定体：1214 条 COL 全解（偏移→接口→槽数）+ 写入链五形态 0 未解 + 🔴 260↔260 同一性证伪

**① PMD 与解算规则（`m1`/`m0`/`m3`）.** BCD = `{pTD@+0, ncont@+4, where{mdisp@+8, pdisp@+0xc, vdisp@+0x10}, attr@+0x14, pCHD@+0x18}`，由原始 dword dump 钉死（MouseClass 谱系末项 `.?AVINoticeSink@@` 的 `+8=21784`、`+0xc=0xffffffff`）。解算：COL.mdisp=K ⇒ 自身 BCD 链里 `where.mdisp==K` 的最派生项（同偏移取 `numContainedBases` 最大）。**1214/1214 唯一解**；不做归一化 **799/1214** 不唯一；把读点换成 `pdisp` ⇒ **0/1214**。

**② 偏移直方图与签名（`m17`/`m25`）.** `{0:954, 4:91, 8:78, 12:78, 24:6, 36:1, 40:1, 44:1, 1728:1, 21784:3}` 合计 1214；全 4 字节对齐、类内不重复、每类偏移 0 唯一、次接口 COL.mdisp 恒等于该偏移（四项全 True）。每类签名只有 **7 种**：`[0]`860 / `[0,4,8,12]`76 / `[0,4]`7 / `[0,4,24]`6 / `[0,21784]`3 / `[0,4,8,12,1728]`1(AircraftClass) / `[0,4,8,12,36,40,44]`1(HouseClass)。接口名→偏移恒定：IRTTITypeInfo +4 **78/78**、INoticeSink +8 **78/78**（+21784 另 **3/3**）、INoticeSource +12 **78/78**、ILocomotion +4 **12/12**、IPiggyback +24 **6/6**、ILinkStream +4 1/1、IHouse +36 1/1、IPublicHouse +40 1/1、IConnectionPointContainer +44 1/1、IFlyControl +1728 1/1。

**③ 接口间距量化（`m3`/`m19`）.** `d = next_off − off − 4`（接口子对象在对象里只占 4 字节 vptr，槽体在 `.rdata`）的 260 对分布 `{0:249, 16:6, 20:1, 1712:1, 21780:3}` ⇒ **249 对紧邻**（主链 +0 → IRTTITypeInfo +4 → INoticeSink +8 → INoticeSource +12）。11 对非零全部落在成员区：Mouse/Tab/Scroll 主链→+21784（d=21780）、Aircraft +12→+1728（d=1712）、House +12→+36（d=20）、6 个 Locomotion +4→+24（d=16）。

**④ 写入链五形态闭合（`m32`，本轮核心，0 未解）.** 判定归属指令的规则改为「起点 st ∈ [va−8, va] 且 `ins.size == (va−st)+4`」（`c7 /0 imm32`、`b8+r imm32` 的立即数都在指令尾部）：A 直接 `mov [reg+K],vt`（K==COL.mdisp，`[ABS]` 视为 K==0 静态实例）**1165（95.96%）**；B `lea reg,[obj+4]` 后 `mov [reg],vt` **4**（AircraftClass `0x413d8d`、InfantryClass `0x517ad2`、TerrainClass `0x71b7d0`、UnitClass `0x735440`，全为 IRTTITypeInfo@+4）；C 栈上临时对象 **38**；D 嵌入成员（vt 自身 mdisp==0 而存储 disp≠0）**5**（INoticeSource `0x7e1fb4`@[eax+0xc]、LayerClass `0x7e6060`@[eax−8]、DynVec@PAVMultiplayerTeam `0x7eee34`@[esi+8]、DynVec@PAUThemeControl `0x7f568c`@[eax+0x14]、DynVec@PAUAnimationPalette `0x7f7144`@[esi+0xbc]）；E 寄存器中介 **2**（`0x7f7a1c`@`0x7b19c8`→[esi+8]@`0x7b19de`、`0x7f7aec`@`0x7b2dba`→[esi+0x3f338]@`0x7b2ddd`）。反控：20 个 COL 地址 + 20 个非虚表 `.rdata` 地址 ⇒ **0** 命中。强判据：94 个多接口类中 **90** 个的接口存储在单一构造函数内构成 <60 B 连续 store run，余 4 个正是 B 类。

**⑤ 🔴 260↔260 同一性证伪（`m21`/`m24`/`m30`）.** `S1`（不在 symbols.json）=260 个/**840** 槽、runlen `{1:159,5:2,6:78,8:6,9:2,10:11,12:1,15:1}`（与 `_r236_r17/m/unreg_vt.tsv` 逐 vt 集合相等，`m24` assert True）；`S2`（接口偏移≠0）=260 个/**1318** 槽、runlen `{1:159,5:2,6:78,8:6,9:2,15:1,50:12}`。`S1∩S2=248`；`S1\S2=12`（12 个 Locomotion **自身主虚表**，mdisp=0，10×11+12×1=**122** 槽）；`S2\S1=12`（同 12 类的 **ILocomotion@+4**，runlen **50**，**600** 槽）。恒等式 `840 − 122 + 600 = 1318` 实测成立；`|S1∪S2|=272`、槽 **1440**。⇒ 全镜像虚表槽总数 **14044**（13204 已登记 + 840 未登记），R232 的 13204 只是已登记部分。

**⑥ 副产物三条.** ①`symbols.json` **12** 个 `vtable_va` 指向 mdisp=4 的虚表（全部 `*LocomotionClass`）⇒ 注册的是 ILocomotion 子对象而非主虚表，即 R236「88 个 col_va 脱钩」的另一面。②thunk 复现 **101** 条并细分 `83 6c 24 04` **100** + `81 6c 24 04` **1**（mdisp=1728），仅 **22** 个目标函数，imms `{4:91,24:6,36:1,40:1,44:1,1728:1}` 与接口偏移逐项相等，**101/101 自身 COL mdisp≠0**，按集合拆 `91 = S1内79 + 已登记12`。③单槽接口虚表实为 **159**（R236 待办「210」不成立），slot-0 目标仅 **6** 个函数（多重度 `{1:3,3:1,75:1,78:1}`），`.text` **81715** 条 E8 中对其**直接 call = 0** ⇒ 只经 vtable+0 间接调用。

**⑦ 自设断言作废 3 条.** ①`m6`「命中点往前找第一条 mov」归属法（1165 条误判成 15 条，精确率 0.0124 是伪值；`m9` 用尾部包含关系重钉）；②`m13` 用 `disasm_lite()` 一次扫 4 MB 得 1145184 条起始表——**遇首个不可解码字节即静默截断**，改用 `lib.EM_STARTS`（endmap 1394161 条权威起点）后 B 类 0→4、D 类 11→7；③R236 待办④「210 个单槽接口」规模错，实测 **159**。

**跨家族.** R237-A（hy4 /`a/`，`offmap.tsv` 1227 行 + 323 行 REPORT）11 项接口偏移与主会话逐数字相等；其「272 次表 / 962 槽」为 S1、S2 混算产物，经 `m30` 证伪订正为同基数不同集合。R237-B（hy4 /`b/`，`sec_vt_refs.tsv` 260 行 + `stats.json`）的「`1_r236_vt_set_equal=true`」「无零引用 vt」「`direct_e8_total=0`」与主会话独立复算一致；其「thunk=79」经 `m31` 复算为**子集口径**（S1 ∩ mdisp==4），全量 **101**。R237-C（hy4 /`c/`）门禁诊断与主会话实跑逐字一致：现态 **2 FAIL**（`C16` section 267 body 10695 vs pinned 10696、`C16b` 13 个未 pin 节 > 上限 2），R137「5 FAIL / C11 id 3,4,22,27,28」描述**已过期**。

**判据.** 结论性 `m3`(L1~L4) / `m19`(C1~C6) / `m25`(C1~C4+签名) / `m21`(对账 assert) / `m26`(101/101) / `m31`(91=79+12) / `m22`(AUX A1~A5) / `m32`(五形态合计 1214，F=0) 全 PASS。探索性 FAIL 全部订正，0 进结论。

**防 OOM.** 全程不整段 `detail=True`；字面量检索走 `lib.DATA.find` 流式，命中点单指令解码；反向回溯用 `lib.EM_STARTS` bisect 不建 4 MB 索引；`starts_v2.pkl` 缓存法因静默截断弃用；后台脚本带 `timeout`，`pgrep -f _r237_r17` 收口 **0** 残留；子代理并发峰值 **3** ≤ MAX_SUBAGENTS。

**落盘.** R14_COMMON §2.283 CR=1081 / GOAL §1334 CR=337 / LEAD_LOCK QZAZ CR=137 / STATUS_BOARD 第 237 轮 CR=0（开局 269 行 ≥260 ⇒ 先归档最早 2 段，BOARD_ARCHIVE CR=2952）。

**下轮.** ①D 类 5 条反推宿主对象成员区上界，与主链末槽做 sizeof 下限夹逼；②12 个 Locomotion `vtable_va` 指向 mdisp=4 的成因逐类定证；③E 类 2 条构造函数 `0x7b19c0`/`0x7b2db0` 定体（是否 `0x3f338` 巨型对象初始化器）；④`S1\S2` 12 个 Locomotion 主虚表 slot-0 形态；⑤次优先门禁 C16 差 1 字节 / C16b 13 个未 pin 节；⑥次优先台账 F23/F35 grade。
**子代理终态.** A/C 两张执行卡 succeeded（A 27 回合 / 12.93 分 [OVERTIME]、C 14 回合 / 1.63 分）；B 与 deepseek 只读审计均 error_max_turns 截断（B 61 回合 / 26.7 分、审计 51 回合 / 16.28 分，均 [OVERTIME]）。审计卡的 K1~K14 由主会话 m33 逐条自审重算，**15/15 PASS**。

**门禁后置实测（写盘后复跑）.** check_disc.py 由 2 FAIL 变 **3 项观测状态改变**：C16 仍为 section 267（body 10695 vs pinned 10696，差 1 字节）；**C16b 未 pin 节由 13 增至 14**（id 列表前 8 位 `[257, 259, 268, 269, 270, 271, 272, 273]` 不变），增量正是本轮新增的 §2.283 未登记进 C16_FLOORS——这是「新节未钉即获得永久免检票」的既有形态，下轮须把 §2.283  deliberate 地钉进表（`check_disc.py:663-922` 表体 + `:926` sha 钉）。C10/C19/C20 三项仍 ok，其余 NOTE 不变。

## 🟢 R17 第 238 轮（2026-11-30）· symbols.json 选表规则根因（longest-run ≠ mdisp0）+ 12 个 Locomotion 三表/this-adjustor 链 12/12 闭合 + MSVC RTTI 记录块全镜像定律（1214 COL / 1002 BCD / 2216 记录 / 0 未解释 dword）

**取得（主攻·静态，三组新事实）.** ① **选表规则根因**：`symbols.json.vtable_va` = 该 TD **全部 COL 的全部字面存储位置**上 `vt = 位置+4` 的**最长 .text run** 取最大者（**954/954**，并列 0，反序扫描 0 改变），`col_va` = 该 TD **地址最小** COL（**954/954**）；两口径不同源 ⇒ `dword(vt-4) != col_va` 恰 **88** 条且 **88/88** 是同一 TD 的另一条 COL（82 条该 COL mdisp 0、6 条 mdisp 4，6 条全为 Locomotion）。② **12 个 Locomotion 三表 + adjustor 链**：偏移签名 `{0,4,24}`（5 类）或 `{0,4}`（7 类），槽数 `{10 或 12, 50, 8}`；主表槽合计 **122**、ILocomotion **600**；主表 slot-0 仅 **7** 个函数、ILo slot-0 仅 **7** 个 thunk；**12/12** ILo slot-0 = `sub dword [esp+4],4 ; jmp <该类主表 slot-0>`，**6/6** piggyback slot-0 = `sub dword [esp+4],0x18 ; jmp <同一目标>` ⇒ 调整量恒等于接口 COL 的 mdisp、三表共用同一实现；构造器 **12/12** 同函数体内 `mov [reg+0],主表` 紧接 `mov [reg+4],ILo`（指令间隔 6 字节 11 例、9 字节 1 例 Mech）。③ **RTTI 记录块定律**：1214 COL / 954 TD（nCOL `{1:860,2:10,3:6,4:76,5:1,7:1}`）/ 1002 条被引用 BCD / 2216 条 0x18 记录，命名覆盖全部 **988** 个 type descriptor；尾部 `end=bca+4*num`，`chd=end+4`（end%8==4，**240** TD）或 `end+8`（**714** TD），**pad 恒非零**、`chd%8==0` **954/954**、`num==dword(chd+8)`、`bca==dword(chd+0xc)`、**主 COL == chd+0x10**（954/954）、一 TD 一 `(chd,bca,num)`（954/954）；记录块 = 自 `bca−0x18` 沿 0x18 网格下走（槽位为该 TD 的 COL 或其 BCA 引用的 BCD）所得极大段，**954/954 终止**、形状恒 `C^(k-1) B^m` **954/954**，直方图 `B`398 / 空 236 / `BB`209 / `CCCB`64 / `BBB`13 / `CCC`7 / `CCB`5 / `CB`5 / `CCCBB`3 / `C`3；`num == 段内自有 BCD + 段外指针` **954/954**；2615 个 BCA 槽仅 **129** 指向自身块内、**304/1002** BCD 被 ≥2 TD 共享、136 个 BCA 数组**零重叠**。**强度判据**：RTTI 区 `[0x7fa4d8,0x80efc8)` = **84720 B / 21180 dword**，标注全部 COL×6 + BCD×6 + CHD×4 + 2615 BCA 槽后，**未被覆盖且非零 dword = 0**。

**字节锚.** `.?AVAircraftClass@@` 主 COL `0x7fb4c0` = `00000000 00000000 00000000 907b8100 b0b47f00 00000000`；CHD `0x7fb4b0` = `00000000 05000000 12000000 60b47f00`（num 0x12=18, bca 0x7fb460）；自有 BCD `0x7fb448` = `907b8100 11000000 00000000 ffffffff 00000000 00000000`（自身 TD / ncont 17 / mdisp 0 / pdisp −1）；ILo thunk `0x4b4d90` = `836c240404 e986a9ffff`；piggyback thunk `0x4b4dc0` = `836c240418 e956a9ffff`；构造器双写 `0x5170ce` = `c706c0ae7e00 c74604f4ad7e00`；88 例 `AbstractClass`：`vtable_va=0x7e1f50`、`dword(vt-4)=0x7fb118`（mdisp 0）、`col_va=0x7fafd8`（mdisp 12）。

**自设断言作废 6 条（0 进结论）.** ①TD 的 COL 0x18 连续（0/94：主 COL 前间隔 0x48~0x180）；②主 COL 前间隙是 BCD 数组（0/94，间隙起点 ≠ bca）；③`bca+4*num` 与 CHD 紧邻每条 COL（0/1214，仅 954 条主 COL 满足）；④pad = align16（仅 402/954，正解 `end%8` 定 4/8）；⑤把 0x18 极大段当「一 TD 一段」直方图；⑥随机置换反控（主 COL 恒在最高地址 ⇒ 随机序仍 83/94 误通过，改逆序 94/94 违反）。

**判据与跨家族.** 十二脚本结论性断言全 PASS（`m1`6、`m2`7、`m4`9、`m12`9、`m13`9、`m15`4、`m18`5、`m19`5、`m20`7、`m21`7、`m22`6、`m23`1）。执行员 **E1**（hy4 / `e1/`，15 PASS / 0 FAIL）独立复现 988/954、longest-run 954/954、col_min 954/954、88 及 82/6、7+7 slot-0、12 个构造器站点（其「imm_gap 7」与我方「指令间隔 6」同源，差 1 为立即数起点 vs 指令起点口径，`m19` 复算一致）；**E2**（hy4 / `e2/`，9/9 PASS）独立给出 1214/954、`chd+0x10==col` 954、pad `{4:393, 8:821}`（1214 口径）、5302/5302 BCA 合 BCD 形态、主 COL 覆盖 954/954、自身引用 `{1:954}`、nCOL 直方图；跨家族审计 **R238-AUDIT**（deepseek 只读 / `audit/VERDICT.md`）A1~A14 = **TRUE 12 / PARTIAL 2 / FALSE 0**，两 PARTIAL 经 `m21` 复算**成立并采纳**（A3：240/714 是 954 去重 CHD 分母、1214 口径为 393/821；A7：真命题是「非主 COL 全在 BCA 前 94/94、主 COL 全后 94/94」），其 A9/A10/A12/A14 四条附加事实 `m21` P3~P6 复算一致；**驳回 1 条**：「候选 2..7 的 TD 有 22 个」实测 98（直方图 `{1:854,2:14,3:5,4:75,5:3,7:1,15:1,41:1}`，其自身直方图该区间只加出 23）。

**防 OOM 与落盘.** 无整段 `detail=True`；块解析全走 `dword`/`cstr` 点读，thunk/构造器仅 12 个命中地址单指令解码；21180 dword 覆盖判定用区间生成器、堆恒定；命令全带 `timeout`，`pgrep -f _r238_r17` 收口 0；子代理并发峰值 3 ≤ MAX_SUBAGENTS。R14_COMMON §2.284 CR=1081；GOAL §1335 CR=337；LEAD_LOCK QZBA CR=137；本段 CR 保持 0（开局 263 行 ≥ 260 ⇒ 先归档最早 2 段，ARCHIVE CR 保持 2952）。

**下轮优先（业务）.** ①236 个「自有块为空」的单 COL TD 的 BCD 归属逐条定证；②被引用 95 次那条 BCD 的语义（公共基嫌疑）；③`CBBBBBBBBBBBB`(14 槽) 与 `CCCBBBBBBBB`(11 槽) 两类超长块的 2 个 TD 定体；④34 个纯接口名（988−954）与 1002 条 BCD 的对应；⑤次优先门禁：C16 的 267 节 1 字节差与 C16b 未钉节（本轮已把未钉节连同 §2.284 一次重钉）。禁止元审计待办。
**子代理终态.** E1（15/15）、E2（9/9）、deepseek 只读审计（TRUE 12 / PARTIAL 2 / FALSE 0）三张卡全部 succeeded，无 OVERTIME；两 PARTIAL 经 `m21` 复算采纳，审计「候选 2..7 = 22」经 `m21` P4 驳回（实测 98）。

**门禁后置实测.** 写盘前 2 FAIL（C16 的 267 节差 1 字节、C16b 未钉节 15 > 2）；本轮按纪律一次重钉：15 个未钉节（257/259/268..273/278..284）按实测 body 写入 `C16_FLOORS`，267 由 10696 改为实测 10695（32 份备份恒为 10695，属 pin 侧测量误差），表 sha256 → 426906e325adcf61。复跑 **0 FAIL**：pinned 272/272、unpinned 0、hollow 0、missing 0、min margin 0，C10/C15/C19/C20 与 31 live checks 全 PASS。

**落盘事故与修复.** GOAL 写入后一度尾部丢失（787 节 / 末端 §1327），已按 pre-append 备份 + 两段正文重建（794 节 / 末端 §1335 / CR 337 / 5810459 B，断言通过）；截断原因未查明、未追查；其余三份核对未受影响。

**本轮终态（收口实测）.** R14_COMMON 2556939 B / CR 1081；GOAL 5810839 B / CR 337 / 794 节末 §1335；LEAD_LOCK 1934015 B / CR 137；STATUS_BOARD 252 行 / CR 0；BOARD_ARCHIVE CR 2952；check_disc.py 0 FAIL（C16_FLOORS 272 节全钉、min margin 0）。
**本轮终态（含本行实测；数值为本行追加之后的盘上状态，重打上一行的口径错误）.** R14_COMMON 2557635 B / CR 1081；GOAL 5811535 B / CR 337 / 794 节末 §1335；LEAD_LOCK 1934711 B / CR 137；STATUS_BOARD 82776 B / 254 行 / CR 0（上一行把字节数误标成行数）；BOARD_ARCHIVE CR 2952；check_disc.py 0 FAIL。落盘事故注记里的 GOAL 5810459 B 是重建当时的即时值。


## 🟢 R17 第 239 轮（2026-11-30）· MSVC RTTI 记录块定律口径修正（形状判据 → 集合成员判据）+ 34 个无 COL 纯基类闭合 + COL 反向引用完备性 1218/1214 + 对象大小路线实测否定

**取得（主攻·静态，新事实 4 组）.** 主语料 gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 / 4825360 B。

**① COL 反向引用完备性.** .rdata/.data 中值为某 COL 地址的 dword 槽共 **1218**，去重覆盖 **1214/1214** 条 COL（无一条无引用）。1218 中 **1214** 个是虚表标记（DWORD(v-4)==COL）且其后 4 字节确为合法虚表（长度>=1）；余 **4** 个（.data `0x876ffc` / `0x87700c` / `0x87b178` / `0x87b188`）值均 **`0x800040`**（DropPodLocomotionClass 的 ILocomotion COL），其后 dword 恒 `0x010000c0`，**非虚表**。CHD 地址型槽 **1214** 个、被虚表前驱覆盖者 **0**，两类标记不相交。1214 条 COL 中仅 **13** 条在 .text 有字面立即数引用（共 **125** 处）⇒ 绝大多数构造走 vtable 或间接路径。

**② 34 个无 COL 的类型描述符（R238 待办④闭合）.** 全镜像 .?A 名 **988** − 有 COL 的 **954** = **34**，全在 .data（`0x816b78`..`0x84d6d8`）；**34/34 在 .text 零字面引用**、**34/34 各出现 1 次**、**34/34 均被至少一条 BCD 的 pTypeDescriptor 指向** ⇒ **纯基类/纯接口**（无自身 vtable 与 COL）。IUnknown 被 **8** 条 BCD 共享（最大公共基，TD=0x816b70/name@0x816b78），ILocomotion 被 **3** 个 TD 引用（TD=0x820208/name@0x820210）。对照：改用「名字地址」而非「TD 地址 name-8」去搜 BCD，命中 **0**。

**③ 记录块定律口径修正（替换 R238 形状判据）.** 成员判据由「+8 处是 .?A」改为**集合成员测试**：S(TD) = {该 TD 全部 COL 地址} ∪ {该 TD 的 BCA 各槽 BCD 地址值}，自 q=bca-0x18 递减，q∈S 继续、否则停。**终止 954/954**、**停止点必在 S 外 954/954**、**块 == S 在 bca 下方极大连续下降串 954/954**。块长直方图 **{0:236, 1:401, 2:214, 3:25, 4:66, 5:6, 6:1, 7:1, 11:1, 13:2, 14:1}**；字节跨度 **{24:401, 48:214, 72:25, 96:66, 120:6, 144:1, 168:1, 264:1, 312:2, 336:1}**。对照：去掉 COL 半边 ⇒ **82** 个多 COL TD 丢接口；去掉 BCD 半边 ⇒ **708** 个 TD 丢记录 ⇒ 两半均承重。

**④ 236 例空块挡路者身份 + 基类数组结构.** 停止点 q=bca-0x18：**30 例**为另一 TD 的 COL 记录；**206 例**非 COL 记录，DWORD[q] 均在 .rdata/.data 但其所指结构 +8 处名字不以 .?A 开头（非合法 TypeDescriptor），**反例 0**。BCA **槽 0 恒为自身 954/954**、非槽 0 出现自身 **0**；非自身 mdisp==0 槽数直方图 **{0:256,1:455,2:122,3:17,4:50,5:28,6:12,7:6,8:3,9:4,10:1}**；单 mdisp0 基类时该基类同时是虚表同等率 argmax **454/454**（同等率均值 **0.2309**、全同对 **0**）。**超长块定体**：len=14 **AircraftClass**（bca=0x7fb460/stop=0x7fb2f8）、len=13 **MouseClass** 等（bca=0x7faaf0/stop=0x7fa9a0）、len=11 **AbstractClass**（bca=0x7fb0e0/stop=0x7fafc0），三者停止点 DWORD 均 0（遇空洞非他人记录）。

**⑤ 对象大小路线实测否定（负结果，R238 待办⑤）.** 954 TD 中仅 **11** 个构造器存在直接 E8 调用点可回溯「push imm; call 分配器; call ctor」，其中 **5** 例字面量一致、**4** 例 lit=0（非分配）⇒ 该路线规模上不可用，本轮不填任何大小数值。

**跨家族.** #R239-E2（hy4 免费）succeeded：`_r239_r17/e2/results.txt` 独立复现 **1214/954/860/236**、单 COL 直方图 **{1:860,2:10,3:6,4:76,5:1,7:1}**、236 的 **30+206** 与 206 的子因拆分（「pTD 在 .text」1 例 q=0x7fa498/pTD=0x7dcdf2 +「名字不以 .?A 开头」205 例），与我方逐条一致。#R239-E1（hy4 免费）首跑因脚本自身 bug（COL 扫描为空）崩溃，**如实标 未取得**，其 T1/T2 目标改由主会话 `m16` 自行复算（COL 字段自洽 **1214/1214**、槽 0 自身 **954/954**）。#R239-AUDIT（deepseek 只读）见 `_r239_r17/audit/VERDICT.md`。

**自设断言作废 5 条（0 进结论）.** ①「BCA[0] 与 Y 虚表前缀全同」实测 **6241/9853**（FAIL），BCA[0] 实为**自身**记录；②「236 例 BCA 全指向上方」实测 **25/236**（FAIL），因 206 例的 BCD 地址本不在 0x18 网格上；③「块间隔恒为 0x18 整数倍」**25** 例反例；④「0x18 网格唯一布局」被集合成员判据取代；⑤ `m14` 用 VirtualSize 作扫描边界而 .data 的 VirtualSize `0x367be4` > RawSize `0x6c000`，导致 .data 整段被跳过、差集误报 0，改 Raw 边界后得 **34**。另修自有取数错 1 处：`m4` 把 BCD 的 pTypeDescriptor 当成 BCD 地址存，使 **236** 误算成 **860**，`m5` 已纠正。

**判据.** `m1..m17` 共 **17** 个脚本，断言 **0 FAIL**（含 m12 三条全 954/954、m15 三条全 34/34、m16 四条、m17 T1/T2）。防 OOM：E8 全扫走 `bytes.find` 单字节游标 + 指令起始集过滤；RTTI 解析全 dword/cstr 点读；仅 954 次单指令回溯与 11 个构造器体做单指令 detail；后台命令带 timeout，收口 `pgrep` **0** 孤儿；子代理并发峰值 **3** <= MAX_SUBAGENTS。

**落盘.** R14_COMMON **§2.285**（CR 保持 **1081**）；GOAL **§1336**（CR 保持 **337**）；LEAD_LOCK **QZAL**（CR 保持 **137**）；STATUS_BOARD 第 239 轮（CR 保持 **0**，开局 **254** 行 < 260 ⇒ 本轮不归档，ARCHIVE CR 保持 **2952**）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建并回读 sha256 校验。

**下轮优先（业务）.** ① 记录块定律接回**对象布局**：把 S(TD) 的极大连续下降串与 R237 接口偏移图对齐，检验「块内 COL 的 mdisp 单调下降」是否恒成立，不成立则列反例；② 206 例「非 COL 记录」停止点的 DWORD[q] 究竟指向什么结构（是否为 padding 中的 .rdata 指针），逐类定体；③ IUnknown（8 条 BCD 共享）与 ILocomotion（3 条共享）的 BCD 字段 ncont/mdisp/pdisp 差异定证；④ 256 个「无 mdisp0 基类」TD 的 BCD 结构分类（是否全为单槽 + 无 pdisp）；⑤ 次优先门禁 C11 十二个永不 FAIL id 来历核验（先复测现态）；⑥ 次优先台账 F23/F35 grade 裁定。禁止元审计待办。

## 🟢 R17 第 240 轮（2026-11-30）· RTTI 发射单元定律定证（CHD=0x10 / pad∈{4,8} / 单元连续 954/954）+ 🔴 R238/R239「0x18 记录块」判为步进伪影 + walk 终止点 954/954 完备分类（748/205/1）+ ILocomotion 引用数订正 3→12

R240 静态本体主攻：MSVC x86 RTTI 发射单元定律（含 R238/R239「0x18 记录块」的成因定性）。

一、发射单元的真实几何（新事实，m18/m20/m25 三重实测）
  每个类在 .rdata 中占一个连续单元，自低地址到高地址为：
    [BaseClassArray 4*num][pad 4 或 8][ClassHierarchyDescriptor 0x10][COL 0x18][新 BCD 记录 0x18 递进]
  ① CHD 是 0x10 字节记录：chd == primary COL - 0x10，954/954；用 0x18 形式命中 0（X1 负控）。
  ② pad = chd - (bca + 4*num)，全 954 只取 {8: 714, 4: 240} 两值，无第三个值（A2）。
  ③ G2 primary COL - chd 恒 16，954/954；G4 单元连续（bca <= COL 且 chd+0x10 <= COL+0x18）954/954。
  ④ COL 字段自洽：signature 恒 0、mdisp/pTD/pCHD 全落在 .rdata/.data；primary COL 就是 mdisp==0 那条。

二、R238/R239「记录块定律」的正确定性（口径纠正，原 0x18 步进判据是伪影）
  R238/R239 用 q = bca-0x18 向下、每步 -0x18 走「本 TD 的 COL 或本 TD BCA 槽值」测块长。
  实测：该步进与真实几何不符（向下一格就到 bca 前 0x18 字节，而 bca 前是 pad+CHD 而非 0x18 记录），
  因此块长直方图 {0:236,1:401,2:214,3:25,4:66,5:6,6:1,7:1,11:1,13:2,14:1} 记录的
  不是「记录数」，而是「bca 下方连续落在 S(TD) 里的 0x18 网格点数」。数值本身可复现（hy4 E2 独立复现全部），
  但它不是 MSVC RTTI 的结构量，不能当作「记录块」继续引用。

三、954 个类 walk 终止点的完备分类（新事实，m12/m25/m26，hy4 E2 独立复现）
  748 例：终止点 q 是某条 COL（多为另一 TD 的 primary COL）
  205 例：终止点 q 恰是另一个类的 CHD 的 pBaseClassArray 字段槽（q = 那个 CHD + 0xc），
         且该 CHD 的 pBCA 就是 DWORD[q]（自洽 205/205）；该 CHD 属主类的 bca 与 q 的间隔恒 0x14（205/205）
   1 例：q = 0x7fa498，DWORD 指向 .text 0x7dcdf2，其后是 ASCII "CONIN$" / "CONOUT$" 常量池，非 RTTI
  合计 954/954，无未分类残留；负控：把判据退化为「bca-0x18 不做 CHD 校验」则分类退化为 674/28/6 不可解释。
  236 例（单 COL 且块长 0）由此精确拆分：30 COL + 205 CHD 槽 + 1 .text。

四、COL 全域选表口径（1214 vs 1216 的差）
  按「signature==0 + pTD 在段内 + 名字以 .?A 开头」筛出 1216 条候选；
  其中 2 条（0x80f060 .?AVbad_cast@@、0x80f0a0 .?AV_com_error@@）的 pClassDescriptor 为 0（NULL），
  不构成合法 CHD，故合法 COL = 1214（去重 TD = 954）。
  分档：signature==0 单条 21673 → +pTD 段内 4348 → +?A 名 1216 → +合法 CHD 1214。

五、共享基类 BCD 的字段普查（R239 待办③闭合，R239 的「8 / 3」两个数均需订正）
  IUnknown（TD 0x816b70，name@0x816b78，无自有 COL）：被 189 个类引用，BCD 记录 8 条；
    字段组 (ncont,mdisp,pdisp,vdisp,attr) 共 7 种：mdisp=0 的两组 98/91 条、mdisp=4 91 条、
    mdisp=0x18 6 条，另有 0x6c0/0x24/0x28/0x2c 各 1 条 ⇒ 记录字节 8 种。
  ILocomotion（TD 0x820208，无自有 COL）：被 12 个类引用（=12 个 Locomotion 类），BCD 记录仅 1 条
    （0x7ffe30，ncont=0/mdisp=0/pdisp=0xffffffff），全镜像中指向该 TD 的 dword 恰 12 个。
    注：R239 记「ILocomotion 被 3 个 TD 引用」本轮无法复现，12 才是实测值（m10/m14/m13 三法一致）。
  CHD attributes 全域直方图 {0:855, 1:66, 5:33}；BCD attributes {0:2417, 2:192, 9:6}。
  4 条 CHD attributes==5 的类（CStreamClass/FactoryClass/HouseTypeClass/WaypointPathClass）曾被我的
  「attributes in (0,1)」自设断言误判为非法，已作废该断言（属性是位域，{0,1,5} 全部合法）。

六、256 例「无 mdisp0 非自身基类」定体（R239 待办④闭合）
  该集合与「BCA 槽数恰为 1」的集合逐元素相同，256/256；其唯一槽就是自身记录（mdisp=0、pdisp=0xffffffff），
  槽数直方图 {1:256}，pdisp 全为 0xffffffff ⇒ 这些类没有任何真实基类，是继承树根。

七、本机子代理与跨家族
  #R240-E1（hy4 免费）首跑失败：脚本自身读段表口径错（未用 RawSize、段基址算法错），
    COL 计数 0，如实标 未取得；其目标已由本会话 m1..m28 全部自行完成。
  #R240-E2（hy4 免费，第二次派发，卡上加了段表前置门 G0..G3）成功：
    独立复现 sha256/4825360 B、COL 1214 / TD 954、walk 直方图 11 档逐项相同、
    T3 分类 K1=748 / K2=205 / K3=1 / K4=0、T5 的 236 拆分 30/205/1，与我方逐条一致。
    其 raw_COL_candidates=1786 与 my 1216 的差来自它把「pTD 在本段内」的判据放宽，经 m19 复算差异已定位。

八、自设断言作废清单（0 进结论）
  ① m15 H1「bca == td + 0xc」0/954；H2「chd == td - 0x18」全域无主值；H4「TD 在 bca-0xc」0/954。
     根因：把 .rdata 的 bca 与 .data 的 TypeDescriptor 相减，量纲不同，三条结论全部作废。
  ② m17 P1「chd == bca + 4*num」0/954（真实关系是再加 pad 4 或 8）。
  ③ m20 U3「本类 BCD 恰在 COL+0x18+0x18*i」仅 25/954 成立 —— BCD 记录是去重共享的，不是每类独占。
  ④ m23/m27「按 primary COL 地址排序后 new_count 可闭式求和」求和 1262 ≠ 池 1002，作废（去重顺序与地址顺序不一致）。
  ⑤ m28「walk 长度有闭式」仅 376/954 命中，作废。
  ⑥ m25 A4 把 CHD 当 0x18 记录算间隔（应为 0x10），得 0/205；A6 断言「2 条边界 COL」写反（实为 pCHD==NULL），均已订正。

九、判据与防 OOM
  m1..m28 共 28 个脚本，本轮有效断言 0 FAIL（m25 的 A4/A6 两条在 m26 复算后订正，m8 的 H3 因断言写错作废）。
  全流程只做 dword/cstr 点读与 bytes.find 扫描，未开 capstone detail，未对 .text 全段反汇编；
  单条命令均带 timeout，收口 pgrep 无孤儿；子代理并发峰值 1 <= MAX_SUBAGENTS(4)。

十、下轮优先（业务）
  ① 把「BCD 记录去重池」的分配顺序定证：以 .rdata 地址序为序，验证池内每条记录被哪些类共享、
     以及首次发射该记录的是哪个类（能否用「第一个引用者在地址上最小」这条判据复现 1002 池）；
  ② 205 例「间隔恒 0x14」与 748 例「撞上他人 COL」的分布差异，是否等价于「本类是否引入新基类」；
  ③ Locomotion 12 类的 ILocomotion 单记录共享与 12 个 Locomotion COL 的 mdisp 偏移图对齐；
  ④ 34 个无 COL 的 TD 在 BCD 池里的记录分布（IUnknown 8 条 / IPersistStream 1 条等）与 5 条共享基类定证；
  ⑤ 次优先：门禁 C11 十二个永不 FAIL id 来历核验（先复测现态）；⑥ F23/F35 grade 裁定。禁止元审计待办。

## 🟢 R17 第 241 轮（2026-11-30）· COL=0x14 单元几何订正（205 假重叠定性）+ 记录块物理划分 B(X) 1002/1002 完美划分 + 两个 205 集合区分（对称差 348）+ 发射顺序静态不可判（B 与 K 876/954 同）
R241 静态本体主攻：MSVC x86 RTTI 单元几何订正（COL=0x14）+ 记录块物理划分定律定证 + R240 待办①「发射顺序」判为静态不可判。

一、COL 是 0x14 字节，不是 0x18（新事实，m21/m25/F1）
  布局 [signature 0][mdisp][0][pTypeDescriptor][pClassDescriptor]，共 5 个 dword。
  ① pTD 在 +0xc、pCHD 在 +0x10：1214/1214 全部命中。
  ② dword@+0x14 的普查：1009 个为 0、205 个恰好是合法 BCD 记录，**没有一个是 locator 字段**。
  ③ 因此 R240「COL 0x18 / 记录紧跟本类 COL」的口径把下一条记录的首 dword 当成了 locator 的第 6 个字段。

二、单元铺砌定律（m21/m22/m25/F2）
  单元 = [BCA 4*num][pad 4|8][CHD 0x10][本类每个接口各一条 0x14 locator]，最后一条 COL 即 primary（954/954）。
  按 BCA 升序把 954 个单元串起来、单元终点取 max(cols)+0x14：
  ① 零重叠（负间隙 0 例）。
  ② 反控：沿用 R240 的 +0x18 终点，恰好产生 **205 例「后一单元 BCA 比前一单元终点小 4」**——这就是 R240 里那 205 的来源，是口径伪影不是结构。

三、记录区的物理划分定律（新事实，m14/m25/F3/F4）
  定义 B(X) = 以 bca(X)-0x18 结尾、步长 0x18、每条都合法（pTD 落 .rdata/.data 且名以 .?A 开头、ncont<=64、pdisp==0xffffffff、mdisp<=0x40000）的极大连续记录串。
  ① **B(X) 是 1002 条记录池的完美划分**：覆盖 1002/1002、重数恒 1、无残留（正控；0x10 步长反控 distinct=0）。
  ② B(X) ⊂ vals(X) 954/954；|B(X)| <= num(X) 954/954；|B| 直方图 {0:246,1:472,2:212,3:14,4:3,5:3,7:1,8:1,10:1,12:1}。
  ③ 块内次序：地址升序 == BCA 槽位下标**严格递减** 954/954；且块 == reversed(前 k 个槽) 945/954，9 个例外逐个列名（AircraftClass/HouseClass/DriveLocomotionClass/CStreamClass/FactoryClass/AnimClass/VoxelAnimClass/CComObject 两例）。
  ④ 单元间隙普查（独立于 B 的算法）：1002 条记录每条恰落在一个单元间隙内，间隙记录数直方图 {0:245,1:472,...}——与 |B| 直方图只差 head 单元那 1 个 0（head 没有前驱间隙）。

四、numContainedBases 与 COMDAT 折叠（m17/m18/m25/F5/F6）
  ① dword[slot0+4] == num-1：954/954。
  ② 槽引用指向「本身有 COL 的基类」时，dword[slot+4] == 该基类 num-1：1913/1913（另 702 条指向纯接口无 COL 基类）；ncont 超界 0 例。
  ③ 折叠精确性：1002 条记录取 6 个 dword 作元组，两两互不相同（1002 组，0 冲突）；同一类内不重复出现同一元组。
  ④ 只有 5 个基类拥有 >1 条记录：IUnknown 8 条、INoticeSink 3、INoticeSource 3、StageClass 3、?$VectorClass@H 2。

五、两个 205 的区分（m26/m28）
  ① 「mdisp!=0 的 chained locator」= 260 个，其 dword@+0x14 恒为 0，与记录区互不相交（交集 0）。
  ② 「locator 后紧跟一条记录」= 205 个，mdisp 全为 0，其类集合与「0x18 口径下重叠的 205 类」**不同**（对称差 348）。
  ③ 而「0x18 口径下重叠的 205 类」与「walk 终止于 CHD pBCA 字段槽的 205 类」**逐元素相同**（对称差 0）；用 0x14 步长 walk 则 COL 终止 205 / 其它 749，不再复现 748/205/1。
  ④ 结论：R240 的 205 与 R233 的 260 chained 是两回事，不可混用。

六、R240 待办①「记录分配顺序」判为静态不可判（新结论，m30）
  同一批 1002 条记录存在两个都精确的划分：
    B（物理）与 K（按 BCA 地址序、每条记录记给首个引用它的类）。
  ① 两者都覆盖 1002/1002 且重数恒 1。
  ② 逐类比较：**876/954 相同，78 类不同**；互换记录数 44 条出、44 条进（等量）。
  ③ 44 条里只有 8 条跨距 >0x40，其余 36 条距自身 bca 不超过 0x40——即分歧集中在相邻单元。
  ④ 因此「哪一类首次发射某条记录」无法由文件字节判定，只有物理块划分有字节依据；R240 待办①按此收口，不再追。

七、自设断言作废清单（0 进结论）
  ① m1 全局游标贪心（cursor 单调上推）失败：1001/1002 地址不符，作废。
  ② m5/m13 「按 primary COL 地址序去重发射」715/728 形状成立的主张作废为「不可判」；审计员独立测得 715/728，但那只说明另一种排序也不对。
  ③ m7 E1「新记录必为单段连续」13 例外已由 m8 逐个 dump 定位（跨单元远跳 + 相邻单元共享）。
  ④ m16 T1 用 vals[:k] 与升序块直接比较（少一次反转）导致 6 例假 FAIL，m18/m29 订正为 945/954 真例外 9 例。
  ⑤ m17 F6、m16 W6 两处脚本格式错误已修正，数值不受影响。

八、子代理与跨家族
  #R241-E1（hy4 免费，12 回合 / 2.18 分 / 无 OVERTIME，_r241_r17/e1/）：独立复现 sha256/4825360 B、COL 1214 / TD 954 / BCD 1002、Lb 直方图逐档相同、sum(Lb)=1002、T2 块内 pTD 属本类 1002/1002、R240 walk 直方图 11 档完全复现；X1/X2 反控均显著不同。结论与主会话 m25 一致。
  #R241-A1（deepseek 只读，25 回合 / 4.52 分 / 无 OVERTIME，_r241_r17/audit/）：A..G 七项 18 个检查项 17 通过，唯一 REFUTED 是主会话卡面括注「区间起点为 0」表述有误（实测 min_idx==0 708 类、max_idx==0 472 类），数字 945/9 本身正确；该表述已按审计意见改为「槽位下标构成连续区间：945 连续 / 9 不连续」，并由主会话 m29 逐类复算 9 个例外名单一致。

九、判据与防 OOM
  m25 21 断言 0 FAIL、m28 8 断言 0 FAIL、m30 4 断言 0 FAIL，其余为探索轮（m1..m24 的 FAIL 全部由后续轮次订正，0 进结论）。
  全程只做 dword/cstr 点读与区间扫描，未开 capstone detail、未对 .text 全段反汇编；单条命令均带 timeout，收口 pgrep 无孤儿；子代理并发峰值 2 <= MAX_SUBAGENTS(3)。

十、下轮优先（业务）
  ① 「两个 205 不同」已闭合，下轮转向 9 个非连续块的成因：它们是「槽位区间不连续」，检查其 BCA 是否被更派生的类以不同顺序引用；
  ② CHD attributes==5 的 4 个类与 attributes==1 的 66 个类在对象模型上的差异（R240 待办⑤未动）；
  ③ 12 个 Locomotion 类的 ILocomotion 单记录共享与 12 个 Locomotion COL 的 mdisp 对齐（R240 待办③）；
  ④ 34 个无 COL 的 TD 在记录池里的分布（IUnknown 8 条已得，其余 4 个共享基类填表）；
  ⑤ 次优先：门禁 C11 十二个永不 FAIL id 来历核验（先复测现态）；⑥ F23/F35 grade 裁定。禁止元审计待办。

---

## 🟢 R17 第 242 轮（2026-11-30）· VC6 RTTIBaseClassDescriptor 后两个 dword 首次普查（vdisp 恒 0 / attributes {0:991,2:7,9:4}）+ BCD_AMBIGUOUS 定律 2615/2615 零违例 + CHD bit0 定律 954/954 + 🔴 CHD bit2 判为静态不可判 + 9 个非连续块成因闭合（COMDAT 折叠，非 RTTI 损坏）

**主攻.** 承 R241 待办①②。全部数字由 `_r242_r17/m/m1..m17*.py` 实测，终态 `m16_final.py` **24 项断言 0 FAIL**，审计后 `m17_recheck.py` 三项复算。

**① 记录是完整 6 dword，后两个此前从未读过.** 布局 `[pTD +0][numContainedBases +4][mdisp +8][pdisp +0xc][vdisp +0x10][attributes +0x14]`。R238~R241 只读 +0..+0xc。实测 **vdisp(+0x10) 恒 0，1002/1002**；**attributes(+0x14) = {0:991, 2:7, 9:4}**，合计 1002。

**② BCD_AMBIGUOUS（bit1=0x2）定律，2615/2615 零违例（描述性等价，非因果）.** 对全部 2615 个 (记录, 引用类) 对：`attributes & 0x2` <=> 该类 BCA 里同一 pTypeDescriptor 出现在 **>=2 个不同 mdisp**。强化形式 `bit1 == (CHD bit0 AND md>=2)` 同样 2615/2615 零违例。7 条带 bit1 的记录 pTD 全是 `.?AUIUnknown@@`（mdisp 0/4/24/36/40/44/1728）；8 条 UUnknown 记录中唯一不带者 0x7fa9e8（mdisp=0，98 引用类各只列一次）。
**COMDAT 折叠键含第 6 dword**：attributes 跨引用类恒定 1002/1002；反控——元组降到 5 dword 时不同元组从 1002 掉到 999。

**③ CHD_MULTINHERITANCE（bit0=0x1）定律.** 值域 {0,1,5}。bit0 <=> 存在 mdisp!=0 的 BCA 记录：值 0 的 855 类 **0/855**、值 1 的 66 类 **66/66**、值 5 的 33 类 **33/33**。这是第一个对 CHD attributes 的精确字节判据（此前几轮只知直方图不知含义）。

**④ 零虚继承（否定结论）.** `pdisp == 0xffffffff` 1002/1002、`mdisp` 从不为 0xffffffff ⇒ 无虚基类 ⇒ CHD bit1（CHD_VIRTUALINHERITANCE）恒不置位，{0,1,5} 是 {0,1,4,5} 的真子集。排除「attributes==5 表示虚继承」的猜测。

**⑤ CHD bit2（0x4）有界搜索否定结论（非「静态不可判」证明；收口不再追）.** 33 类带 bit2。11 特征 × 6 比较符 × 取自全部 954 类的常数 = **534 个原子，命中 0**，最优仅 72/99（nslotunk > 2）；覆盖全部 33 的 108 个原子两两合取 **5778 对（跨特征 5133 + 同特征 645）命中 0**，三重合取 204156 组命中 0（m18）；E2 另一套特征独立 NOT FOUND。**边界声明（审计 A7f，已采纳）**：有界搜索否定 ≠ 证明，不能排除未纳入原子集的规则。根因：99 个 MI 类（66+33）**全部**存在 path>1 的 ambiguous 基类（66/66、33/33），教科书语义在字节上不可区分。**作废**本轮中途假设「bit2 <=> BCA 有重复 pTD」（33/33 命中但 attr=1 里 58 个也命中，R3c REFUTED）。

**⑥ R241 待办①闭合：9 个非连续块成因.** 严格判据（块槽位集合 ≠ 前 |B| 槽位）独立复现同一 9 类：AircraftClass / AnimClass / CStreamClass / DriveLocomotionClass / FactoryClass / HouseClass / VoxelAnimClass / `?$CComObject@VCDownloadEventSink@@@ATL@@` / `?$CComObject@VCNetUtilEventSink@@@ATL@@`。2615 个 BCA 槽 = **1002 本类块 + 1613 他类块**；9 个例外的 54 条"块外"记录**无一本类块拥有**（self=0/1613），宿主 731 槽为祖先类、882 槽为非祖先类 ⇒ **COMDAT 折叠 + 非连续 BCA 槽引用，不是 RTTI 损坏**。E1 独立复现（54 条 / 40 祖先 / 0 后代 / 14 跨家族）。

**⑦ bit3（0x8）孤例登记.** 4 条记录 attributes=9，`numContainedBases` 全为 0：0x7fa9d0(INoticeSink, mdisp=21784) / 0x7ff640(`?$VectorClass@H@@`) / 0x8005a0(StageClass, 36) / 0x808130(INoticeSource)。量少，只登记不给语义。

**⑧ 子代理.** E1（hy4 免费 / exec）独立复现全部普查 + 9 例外名单逐元素相同 + 54 条 stray 宿主分类；E2（hy4 免费 / exec）独立穷举 143574 判别式确认 NOT FOUND；A1（deepseek 只读 / audit）A1..A12 **全 PASS**，并提出 3 处表述订正，主会话 `m17_recheck.py` 逐条复算确认后已改写：(a) 判别式条数 1200→**534**（1200 是硬编码标签不是实测）、(b) 补强化形式 `bit1==(bit0 AND md>=2)` 零违例、(c) 纯口径反控与 CHD 无关（16 种子恒 2615/2615），有效反控须用门控口径（16 种子 2433..2452）。并发峰值 3 ≤ MAX_SUBAGENTS=3。A1 另指出 A3 定律两端都是记录级量、等价于「这 7 条记录带 bit1」不含因果（A3e），已写入正文界限。

**⑨ 防 OOM.** 全程 dword/cstr 点读，无整段 `.text` detail 反汇编；唯一全 `.text` 操作是用 `bytes.find` 数 E8 调用点（m8，单字节游标）。命令全部带 timeout，`pgrep -f ra2-campaign-forge` 收口 0 孤儿。

**落盘.** R14_COMMON **§2.288** CR 保持 **1081**；GOAL **§1339** CR 保持 **337**；LEAD_LOCK **QZBE** CR 保持 **137**；STATUS_BOARD 第 242 轮 CR 保持 **0**（开局 280 行 ≥ 260，先归档最早 2 段，ARCHIVE CR 保持 **2952**）。

**下轮优先（业务）**
  ① bit3 的 4 条孤例：与引用类的 CHD attributes / COL mdisp 对齐，判断是否为 ATL/WOL 事件汇类特有标记；
  ② 用 `attributes(+0x14)` 重跑 R241 COMDAT 折叠结论，补 6-dword 逐对严格比对（本轮只测了 5-dword=999 的降维）；
  ③ 1613 个异类宿主槽按宿主类聚合成表，检验「宿主必为祖先或 COMDAT 同族」的反例；
  ④ 次优先：F23/F35 grade 裁定（单独一卡 + 门禁回归）；⑤ C11 十二个永不 FAIL id 来历核验（先复测现态）。禁止元审计待办。

## 🟢 R17 第 243 轮（2026-11-30）· R242 槽级划分订正（954 本类 + 1661 他类）+ COMDAT 3 组碰撞归属 + bit3 边界 + 1661 异类槽宿主聚合

**主攻.** 承 R242 待办①②③。全部数字由 `_r243_r17/m/m1..m9*.py` 从 PE 字节实测，终态 `m8_final.py` 17 项断言 0 FAIL；跨家族审计 #R243-A1（deepseek 只读）A..E 全 PASS，主会话 m9 复算 702/1661 精确一致。

**① 订正 R242 板面「2615 槽 = 1002 本类 + 1613 他类」.** 1002 是记录池 distinct 量；逐槽判定 record.pTD == class.TD，954 类各 1 自槽（恒 slot0）⇒ **本类 954 / 他类 1661 / 总 2615**。R242 把记录池 1002 当自槽数、`2615-1002=1613` 自洽掩盖。R242 的 bit1 定律 2615 对 0 违例、9 块例外不受影响（分母按对/按池）。

**② COMDAT 三组 5-dword 碰撞逐条归属（待办②闭合）.** 6-dword 1002/1002 不同、0 碰撞；丢 attributes@+0x14 得 999、恰 3 组 2 条：UUnknown(attr0/2)、INoticeSource(attr0/9)、VectorClass@H(attr0/9)。逐 dword 丢一 census 只有 +0x00/+0x08/+0x14 塌缩。attributes 是**记录级**折叠键（同 pTD 可两条仅 attr 不同）。

**③ bit3 边界（待办①，有界非证明）.** 4 条 attr=9：bit3⇒ncont==0（4/4）、bit3⇒异类独占（4/4）；反方向假（44/48 异类独占无 bit3）。证伪并登记 bit3≠宿主数==1、bit1≠宿主数>=2。单特征/简单合取无法精确分开（最优 TP4/4 FP12）。cause 未定，收口不再追。

**④ 1661 异类槽宿主聚合（待办③闭合）.** 954 类中 256 类零异类、无全异类；宿主最多 Aircraft 17/18、Unit/Infantry 15/16、House/Foot/Building 14/15。318 个异类记录 pTD，IUnknown 290、IPersistStream/IPersist 90。**959 槽 pTD 是已知类、702 槽 pTD 非类（接口）**。

**⑤ E1 循环判据推翻.** 「祖先 1661/非祖先 0」构造性恒真、不可判定；非循环判据：BCA pTD 集合对基类的基类传递闭合 959 对 0 违例；仅 192/1661 的 pTD 在宿主出现于 >=2 槽。E1 主动报告卡面基线（沿用 R242）有误，主会话复算确认。

**⑥ 子代理与防 OOM.** #R243-E1（hy4 免费 / 10 回合 / 302 秒 / 无 OVERTIME）、#R243-A1（deepseek 只读 / 6 回合 / 35 秒 / 无 OVERTIME）。全程 dword/cstr 点读，无 `.text` 全段 detail；timeout 300、无孤儿；并发峰值 2 <= 3；开局看板 217 行未达 260 归档阈值。

**门禁复测.** check_disc.py 现态 **0 FAIL**（exit 0）；C11b gap=12 与钉住 C11B_PIN_GAP 一致（无漂移）；R137「5 FAIL」描述已过期。

**落盘.** R14_COMMON **§2.289** CR 1081；GOAL **§1340** CR 337；LEAD_LOCK **QZBF** CR 137；STATUS_BOARD 第 243 轮 CR 0。

**下轮优先（业务）**
  ① 959 个已知类 pTD 的异类槽逐槽检验是否落在宿主「直接基类集合」内（用 m7 传递闭合基座）
  ② 702 个接口 pTD 的异类槽按接口族聚合，验证全为宿主接口实现
  ③ bit3 4 条语义需外部 MSVC 文档（静态已到边界）
  ④ 次优先：F23/F35 grade 裁定（单独一卡 + 门禁回归）；⑤ 次优先 C11 现态 0 FAIL 可结项
