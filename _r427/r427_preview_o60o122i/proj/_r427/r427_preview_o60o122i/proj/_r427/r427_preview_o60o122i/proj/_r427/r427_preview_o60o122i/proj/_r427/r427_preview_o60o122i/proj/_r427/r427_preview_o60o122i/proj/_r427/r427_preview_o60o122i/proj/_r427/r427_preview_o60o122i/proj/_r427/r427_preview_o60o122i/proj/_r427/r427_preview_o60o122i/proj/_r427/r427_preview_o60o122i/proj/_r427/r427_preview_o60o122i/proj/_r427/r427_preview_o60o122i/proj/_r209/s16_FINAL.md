# R209 第 16 段 定稿（主会话实测）

## 0. 本轮最重要的一句话
历史全部 RTTI 族统计（D=764/Q=94/J=33 等）都建立在「函数体解到第一条 ret/jmp/int3 即停」的口径上；
该口径在 891 个 slot0 函数中系统性漏解 **118 个**函数的后续分支。改为「续解直到无分支指向」的口径后：
D=769 / Q=100 / J=22，Q 族 HRESULT 覆盖 99/100（原 93/94 的 93 是真的，94 是漏算分母）。

## 1. 口径依赖量（谁是最脆弱的一环）
- cstr 搜索窗口长度直接决定 COL 数：64→1185 / 96→1205 / 120→1209 / 128→1211 / 160→1214 / 256→1214。
  历史脚本用 cstr(td+8,120)（m147_three.py 第 27 行）⇒ 只找到 **1209** 张表，漏 5 张。
  漏掉的 5 张类名长度 122/124/131/133/135 B：
  COL 0x802e68 = DynamicVectorClass<DistributionObject<BuildingTypeClass*>>（vt 0x7eaac0, slot0 0x5104a0）
  COL 0x80bfa8 = DynamicVectorClass<DistributionObject<AITriggerTypeClass*>>（vt 0x7f485c, slot0 0x6f2720）
  COL 0x80d8b8 = VectorCursor<rc_ptr<Conflict>>（vt 0x7f6f98, slot0 0x765770）
  COL 0x80dad8 = VectorCursor<rc_ptr<GameOption>>（vt 0x7f7028, slot0 0x7669f0）
  COL 0x80e2b8 = VectorCursor<rc_ptr<Territory>>（vt 0x7f72d4, slot0 0x76f120）
  ⇒ 1214 才是真值；1209 是窗口截断伪值。凡报 1209 的历史结论须重钉。

## 2. 首终止截断漏洞的实例与量化
### 2.1 实例 0x414290（.?AVAircraftClass@@ 的 slot0）
- 完整体 0x414290..0x4142ee = **95 B / 43 条**，两条 `ret 0xc`：0x4142d7、0x4142ec。
- 第二分支起点 0x4142da 是体内 `je`（0x4142bf）的目标 ⇒ 属本函数，不得截断。
- 首终止口径只解 74 B / 32 条，丢掉 0x4142da..0x4142ec 的 AddRef 与第二出口。
- 该函数是 891 个 slot0 里**唯一**在两种口径下都无 HRESULT 立即数的 Q 族成员；
  原因已查明：HRESULT 由被调 0x410260 产生（E_POINTER/E_NOINTERFACE 在该函数体内），0x414290 只转发。

### 2.2 全族量化（slot0 唯一 891）
| 口径 | D | Q | J | Q 有 HRESULT | D 有 vptr 复位 | 体长恰 73 B |
|---|---|---|---|---|---|---|
| A 首终止截断（历史） | 764 | 94 | 33 | 93/94 | 702/764 | 392 |
| C 认 j*/call 目标续解 | 766 | 100 | 25 | 99/100 | 706/766 | 392 |
| D 只认 jcc/jmp 目标续解（定稿） | **769** | **100** | **22** | **99/100** | **706/769** | **392** |
| E 只认 jcc 目标 | 769 | 100 | 22 | 99/100 | 706/769 | 392 |
- A 与 D 在 891 个函数中结论不同 **118 个**；C 与 D 只差 3 个（0x7ca993/0x7ca9e4/0x7cac13：C 判 J，D 判 D）。
- 「73 B 峰值 392」在四种口径下完全不变 ⇒ 该数是稳健量，可继续引用。
- C 口径会把「体内 call 目标恰为相邻函数入口」的 14 个函数误吞，故定稿取 D（只认 jcc/jmp 目标）。
- 定稿口径 D 下仍无 HRESULT 的 Q 族成员只有 0x414290（理由见 2.1）。

## 3. 0x414290 语义链（Q 族唯一特例的解释，新事实）
字节证据（_r209/m159_body.py、m164_qi.py）：
- 0x414290：`push ebx` ... `call 0x410260`（先整体委托）→ `test eax,eax` `jge 0x4142e9`（成功直接返回被调结果）
- 失败路径：`mov ecx,4` `mov edi,0x7e9b40` `repe cmpsd`（16 B riid 比较）→ `jne 0x4142df`
- 命中：`lea eax,[ebx+0x6c0]` `mov [ebp],eax`（写 *ppv = this+0x6c0）`mov ecx,[ebx]` `call [ecx+4]`（vtbl 槽 1）
- 0x7e9b40 = GUID {820F501C-4F39-11D2-9B70-00104B972FE8}，16 B 全镜像出现 **2** 次（0x7e9b40、0x822410）。
- 0x414290 在 .rdata 的唯一 dword 引用 = 0x7e22a4；其前置 0x7e22a0 = COL 0x7fb4c0（.?AVAircraftClass@@）⇒ vt=0x7e22a4，槽号 0。
- `mov edi,0x7e9b40` 的 imm32 在全 .text 只出现 **1** 次（0x4142b2）。

## 4. 0x410260 = IID 分发器（新事实）
- 体 0x410260..0x4102fa，3 条 ret（0x41026f / 0x4102ec / 0x4102f8），其后 0x4102fb..0x4102ff 为 5×0x90。
- 体内比较 4 个 IID：
  0x7f7c90 = {00000000-0000-0000-C000-000000000046}（IID_IUnknown）
  0x7f7c80 = {00000109-0000-0000-C000-000000000046}
  0x7f7c70 = {0000010C-0000-0000-C000-000000000046}
  0x7e9ae0 = {170DAC82-12E4-11D2-8175-006008055BB5}
- 体内 HRESULT：0x80004003(E_POINTER) 与 0x80004002(E_NOINTERFACE)。
- 三个 IID 在镜像内各有 .data 副本：0x817bc0 / 0x820270 / 0x818858（同一 16 B 字节）。
- 全镜像 E8 调用站点指向 0x410260 的只有 **1** 个：0x4142a2。

## 5. 反控与自测（本轮我自己犯并已订正的错）
- 我的 m158/m164 首版用 cstr(td+8,120)，得 COL=1209，与历史 1214 冲突；m168 的窗口扫描定位为口径问题，
  m166/m167 用 256 窗口复算得 1214 ⇒ **我错，历史对**。已在脚本内留下窗口表作为回归。
- m171 首版把 nop 填充当作函数起点 ⇒ 出现 10 个 X 类未定界；改为「跳过填充再取起点」后归零。
- m173/m176 用「已知入口集封顶」把 14 个函数误截断，定位为 call 目标与相邻入口重合；m177 的 D 口径修正。
- m170（执行员）独立自行发现「77 个翻转样本属相邻虚函数入口混淆」并加了标记，与我的 C→D 修正方向一致。
- 执行员 #663 如实指出我卡面写错的段边界（我把 .rsrc/.detour 写成 0x77a000/0x793000），实测为 0xb7a000/0xb93000；
  并且指出 0x86f064 等地址在磁盘镜像 **可读**（.data rawsize 0x6c000 ⇒ 到 0x87e000），我的"内存镜像口径"判断不成立。
  ⇒ 采纳执行员订正，本段撤回该条。

## 6. 脚本与产物
- _r209/m158_probe.py / m159_body.py / m161_multiret.py / m162_guid.py / m163_slots.py / m164_qi.py
- _r209/m165_col.py / m166_recon.py / m167_colcmp.py / m168_window.py
- _r209/m169_ab.py / m171_funcs.py / m172_diag.py / m173_limit.py / m174_final.py / m175_rict.py
- _r209/m176_verify.py / m177_ruleD.py（定稿脚本，输出 m177.json）
- 执行员产物：m160_disk.py/.out/.json（32/0 PASS）、m170_family.py/.out/.json/_bodies.txt（4/0 PASS，含 OVERTIME）

## 7. FACT_INDEX 收口（本段落地）
- 新事实项 **F57**（[已证]）：函数体定界口径前置条件 + 全部实测数字。
- 版本目录 **R17_R131_FACTINDEX_V617**，sha256 5d98a176dff26618f769e19307084d0d9a898f7a51d13ee4a33c06de7826a3c4，
  373930 B，57 数据行（F01..F57）；指针 FACT_INDEX_CURRENT.md V616→V617（声明轮次 R209S16）。
- 三处同步重钉：facts_floors.py（EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / GRADES[F57] / FLOORS[F57]=(984,266)
  / D3 57 行 / D4 range(1,58) / MASTER 0a3d41df…）、gate_runner.py（LEDGER→V617）。
- C16_FLOORS 显式重钉三新节：251:3906 / 252:5817 / 253:3959，表项 242→245 节，
  C16_FLOORS_SHA256 b87ad91d…→7107d0f12bcf1d96…。
- 三门禁实跑 exit 0（check_disc / facts_floors / gate_runner）。首跑曾报 C16b unpinned 3>2 与
  C20/G3c/G3d 不一致，均为显式重钉后才绿，非「本来就绿」。

## 8. 口径差异（执行员 vs 主会话，必须记明）
执行员 #664 的 A 基线为 D=768/Q=100/J=22，主会话 A 为 D=764/Q=94/J=33 —— 两套「首终止」实现不同，
故其 flip_total=178 与主会话的 118 不可直接比较。但其 cstr 窗口敏感性 6/6 与主会话完全一致
（1185/1205/1209/1211/1214/1214），这是本段最关键发现的独立确认。

## 9. 跨家族审计 #665（deepseek 只读）
11:22 派单、预算 50 分钟，截至收口仍未返回（无 audit_s16.txt）。按 §2.12 规则 D：
不采信任何未复算的审计主张；本轮全部结论 = 主会话自测 + 执行员独立复现，审计项留待下轮补记。
