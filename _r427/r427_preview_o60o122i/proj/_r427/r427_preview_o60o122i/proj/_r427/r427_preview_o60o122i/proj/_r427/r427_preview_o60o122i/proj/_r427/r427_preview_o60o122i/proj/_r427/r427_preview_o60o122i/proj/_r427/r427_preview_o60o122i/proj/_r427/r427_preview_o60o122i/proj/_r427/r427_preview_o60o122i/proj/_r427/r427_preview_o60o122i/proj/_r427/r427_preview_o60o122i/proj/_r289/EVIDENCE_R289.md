# R289 · TechnoClass+0x21c 是 HouseClass*（推翻 R288 的「标量」结论）

## 开局问题与判别观察

问题：TechnoClass 偏移 +0x21c 是标量（队伍索引/引用计数）还是对象指针？若是指针，指向哪个类？

判别观察（三条互相独立，全部机械可验）：
1. 若为指针，必然存在「读进寄存器后直接用该寄存器做内存基址」的站点，且该基址的字段偏移集合应能收敛到单一类。
2. 若为指针，其消费者必然是「先判空、再与某个单例比较、再派生一个缓存布尔」的形态，而不是纯整数比较。
3. 若 R288 的「零处指针形态」成立，则任何一条直接解引用站点都足以推翻它。

三条全部实测命中。

## 结论

**A · 写站点 10 处，其中 9 处属于 TechnoClass，1 处（0x669a54）属于另一个类。** 写站点全表（字节逐条实测）：0x595aa5 `89 9e 1c 02 00 00`（ebx=0）、0x665958 `89 ae 1c 02 00 00`（ebp 整块清零）、0x669a54 `89 86 1c 02 00 00`（eax=0x7514d0 返回值）、0x69712e `c6 85 1c 02 00 00 01`（byte 1）、0x6f2d1b `89 96 1c 02 00 00`（edx=[esp+0x14]）、0x6f4610 `89 9e 1c 02 00 00`（ebx=0）、0x701735 `89 ae 1c 02 00 00`（ebp）、0x7018c4 `89 81 1c 02 00 00`（eax=参数）、0x707a8e `89 9e 1c 02 00 00`（ebx=0）、0x75f1d3 `89 96 1c 02 00 00`（edx）。另有 2 处 `[esp+0x21c]` 栈局部写（0x4b8f1f / 0x632838）属栈帧，不计入对象字段。

**B · TechnoClass 身份直证。** 0x7f4960 的 RTTI（vt-4 取 COL，COL+0xc 取 TypeDescriptor，TD+8 取名）为 `.?AVTechnoClass@@`；构造函数 0x6f4500 在 0x6f450d `c7 06 60 49 7f 00` 写 [esi]=0x7f4960，并在 0x6f4515 / 0x6f451c / 0x6f4523 依次写 +4/+8/+0xc = 0x7f4944 / 0x7f493c / 0x7f4934（四条子对象视图，RTTI 同为 TechnoClass）。同一函数 0x6f4610 把 +0x21c 清 0、0x6f4616 把 +0x41a 清 0，随后 0x6f4623 `b9 78 ec a8 00` + 0x6f462c `ff 52 10`（[vtable+0x10]）把 this 登记进 0xa8ec78（RTTI 0x7e17ac = DynamicVectorClass<TechnoClass*>，R288 已直证）。

**C · 唯一消费者是 vtable 槽 9 = 0x6f3f40，形态为「判空 + 单例比较 + 布尔派生」。** 0x6f3f43 `8b 86 1c 02 00 00` 读 +0x21c；0x6f3f49 `85 c0` + `74 18` 判空（空则跳过，保持 +0x41a 原值）；0x6f3f4d `39 05 4c 3d a8 00` 与全局 [0xa83d4c] 比较；0x6f3f53 `75 09` 不等跳 0x6f3f5e；0x6f3f55 `c6 86 1a 04 00 00 01` 相等写 +0x41a=1；0x6f3f5e `c6 86 1a 04 00 00 00` 不等写 +0x41a=0。0x6f3f65 起继续读 [esi] 取 vtable 并 call [eax+0x84]。⇒ +0x21c 是「指向某个 House 对象」的指针，+0x41a 是「它是否为本位玩家」的缓存布尔。

**D · [0xa83d4c] 是玩家本位 HouseClass*。** 0x688109 `89 2d 4c 3d a8 00` 把 ebp 存入 0xa83d4c，并被 0x6880ff `85 c0` + 0x688107 `75 0d` 门控（[esp+0x10]==0 才写）；ebp 来自 0x687fc3 `call 0x4f54a0` 的返回值（0x687fc8 `mov ebp,eax`），调用前 0x687f9b `68 b8 60 01 00` push 0x160b8、0x687fa8 `call 0x7c8e17` 分配、0x687fc1 `8b c8` 装 ecx。0x4f54a0 在 0x4f5dcc `c7 45 00 a0 a8 7e 00` 写 [ebp]=0x7ea8a0，RTTI 实测 `.?AVHouseClass@@`。同一站点 0x68810f `c6 85 ed 01 00 00 01` 把该 House 的 +0x1ed 置 1。⇒ 0xa83d4c = 玩家本位 House，其 +0x1ed = 「本位玩家」标志，与 R288 的 0x50b6f0 分支语义吻合。

**E · 0x50b6f0 的实参就是 HouseClass*。** 该函数 0x50b6f9 `8a 81 ec 01 00 00` 读 [ecx+0x1ec]、0x50b703 `8a 81 ed 01 00 00` 读 [ecx+0x1ed]，二者正是 HouseClass 构造器 0x4f54a0 在 0x4f56e5 `88 9d ec 01 00 00` / 0x4f56eb `88 9d ed 01 00 00` 清 0 的两个字节（ebp=this，ebx=0）；模式非 0 分支 0x50b716 `8b 15 4c 3d a8 00` + 0x50b71e `3b ca 0f 94 c0` 就是 (ecx == 玩家本位 House)。全镜像 217 个 0x50b6f0 直接调用点中，ecx 由 `mov ecx, dword ptr [X+0x21c]` 直接装入的 174 个（8 条指令窗口 146 个）。CreateTeam 0x731060 的 0x731083 `8b 8e 1c 02 00 00` + 0x73108d/0x731095 正是这条链。

**F · 直接解引用 355 处，R288「零处指针形态」被推翻。** 判据：`mov REG, dword ptr [BASE+0x21c]` 之后 8 条指令内出现 `[REG]` / `[REG+disp]` / `[REG*4]`，且此前未重定义 REG。实测 355 处。样例：0x413f98 `8b 86 1c 02 00 00` → 0x413fa3 `8b 40 34`（读 +0x34）；0x4140d6 → 0x4140dc `mov byte ptr [eax+0x1fc], 1`；0x415a60 → 0x415a66 `mov eax, [ecx+0x1e0]`；0x43bf0b → 0x43bf11 `mov byte ptr [ecx+0x5778], 1`；0x44004f → `mov byte ptr [eax+0x5778], 1`。

**G · 被指对象的 83 个字段偏移中 75 个落在 HouseClass 构造器写集合内。** 0x4f54a0 全函数 1023 条、首 ret 0x4f6537、最大字段偏移 0x160b4，分配尺寸 0x160b8 ⇒ 该类对象尺寸 0x160b8。83 个解引用目标偏移里 8 个不在 [ebp+off] 写集合：0x108 / 0x258 / 0xe54 / 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750。其中 0x5704 在 0x445265 上下文里是 `lea ecx,[eax+0x5704]` 后 `call [edx+0x14]`（子对象虚调用），0x5750 在 0x7398de `mov [edx+0x5750], esi`，0xe54 有 6 个独立写者且其邻近代码不出现 HouseClass vptr ⇒ 这 8 个属于同一对象的其它视图/子对象或跨类复用偏移，不影响主结论（TechnoClass 侧的最大字段偏移仅 0x514，HouseClass 侧到 0x160b4，解引用集合的整体量级只在 HouseClass 量级下成立）。

**H · 同偏移跨类复用（R288 的用例）。** 0x669a54 所属函数（0x66931d 起）体内 0x6699fe / 0x669a3f 两次 `call 0x7514d0`，后者是「按名查表返回索引」函数：0x75151b `8b c6` 返回循环下标 esi，无命中 0x751516 `83 c8 ff` 返回 -1；表基址 [0xb1d37c]、计数 [0xb1d388]、初始化标志 byte [0xb1d384]（0x750311 唯一写 =1）；比较用 0x7c8d20（ASCII 折叠大小写无关 strcmp，0x7c8d4a `2c 41` / `3c 1a` / `1a c9` / `80 e1 20` / `02 c1` / `04 41`）。该函数的 +0x21c 存的是索引，不是指针 —— 同一偏移在不同类里语义不同，这正是 R288 误判的来源。

**I · 对齐反控。** +0x218 引用 416、+0x220 引用 70、+0x21a / +0x21b 引用 0、+0x21d / +0x21e 各 1。0x21c 的 1302 条引用是真实对齐 dword 字段。

## 复算

- `_r289/m35_final_verify.py` — 27 项 27 PASS / 0 FAIL（vtable/RTTI/ctor 字节、槽 9 语义、0xa83d4c 链、0x50b6f0 双分支、0x41a 九写者）。
- `_r289/m42_ext.py` — 8 项 8 PASS / 0 FAIL（字段包含律、分配尺寸、0x41a 语义、R288 证伪、相邻偏移反控）。
- `_r289/m43_recheckA.py` — 7 项 7 PASS / 0 FAIL（卡 A 数字复算：174 / 146 两口径、逆向控制、分配点三字节、模式 4 比较点）。
- `_r289/m39_deref.py` / `m40_offsets.py` / `m45_gaps.py` / `m46_gapctx.py` — 直接解引用普查与偏移归属明细（一次性输出，未开 detail）。
- 全部复用 `_r281_lead/insn.tsv`，未重扫 .text，未对整段开 detail。

## 未取得

① 0xa83d4c 的另一写者 0x68ace9 来自 [0xa8022c]+idx*4（索引来源未定）；② +0x1ec 的业务名（HouseClass 侧 0x6880ad 置 1 的条件已见「[esp+0x10]==0」但语义未定）；③ 8 个未落构造器写集合的偏移（0x108/0x258/0xe54/0x570x/0x5750）各自的子对象归属；④ 0x6f3f40 后续 0x84 槽调用链的语义。

## 跨家族审计 #1066（deepseek-v4.1-flash，24 轮 / 11.6 min，预算 2 min ⇒ OVERTIME 如实记录）

判定：A1 CONFIRMED、A2 CONFIRMED（一处措辞需订正）、A3 CONFIRMED、A4 CONFIRMED（门控量需说准）、A5 CONFIRMED（限定 TechnoClass 作用域）、A6 CONFIRMED、A7 PARTIAL。
反控：① 多类共用偏移「成立但结论不受影响」——9 个对象写站点中 4 硬归属（0x6f4610 / 0x6f2d1b / 0x701735 / 0x707a8e）+ 1 软归属（0x7018c4），4 处不可归属（0x595aa5 / 0x665958 / 0x669a54 / 0x75f1d3）；② 「0 处直接解引用」REFUTED，给出 0x6f9f42 → 0x6f9f48 读 House+0x1ec 的闭环硬例，另 0x6f49d2 → 0x6f49de、0x6fa963 → +0x30；③ A5 过强部分成立，反例 0x69712e 是 byte 写且 0x697135 写 +0x21d、0x665650 类构造函数写 +0x21c 属另一类。

主会话复算 `_r289/m48_audit_recalc.py` 15 PASS / 0 FAIL，采纳五条：
1. 0x6f4623 是 `b9 78 ec a8 00`（mov ecx,0xa8ec78），call 只在 0x6f462c `ff 52 10`；0x6f4628 `89 74 24 10` 传的是 &this（VectorClass::Add 取指针的指针）。
2. 0x7018c0 全语料 0 个 call/jmp 指向，且全镜像逐段 4 字节对齐扫描无任何指针等于 0x7018c0 ⇒ 软归属，只能靠 +0x21c / +0x41a 字段配对。
3. 0x6f9f48 `8a 81 ec 01 00 00` 印证「+0x21c 所指对象的 +0x1ec」。
4. 0x69712e / 0x697135 的字节语义（该类同偏移是字节/位域）。
5. 0x4f54a0 返回 this（0x4f652f `8b c5`、0x4f6537 `c2 04 00` ret 4）；0x52d9de / 0x685231 两处 0xa83d4c 清零前均有 `33 db`。

审计 0 条 REFUTED、0 条与本方冲突。据此把结论作用域限定为「TechnoClass 的 +0x21c 是 HouseClass*」，不外推到全语料。

## 本轮门禁与四件套

- check_disc.py 首跑 exit 1（C16b unpinned 3 > 2，ids [355,356,357]），按纪律把三节显式重钉进 C16_FLOORS（355:4322 / 356:2569 / 357:2633，= 实测字节 //2）并同步重算 C16_FLOORS_SHA256 = f5e8547ef37c998776ec98a4592ba90da43c56609ed4a4dd698c410259d767a7；重跑 exit 0，C16 345 节全钉 unpinned 0，C19 6de76442 / 531303 / R17_R131_FACTINDEX_V646，C20 三路一致。
- 看板写入后 270 行 ≥ 260，先 wx 独占备份再归档最早两段（R286 2026-12-01 与 R287 2026-12-01，共 117 行）到 BOARD_ARCHIVE，看板 270 → 153 行，归档 CR 2952 未变。
- 五 CR 写入与修订后复测：R14_COMMON 1081 / LEDGER 337 / LEAD_LOCK 137 / STATUS_BOARD 0 / BOARD_ARCHIVE 2952。
