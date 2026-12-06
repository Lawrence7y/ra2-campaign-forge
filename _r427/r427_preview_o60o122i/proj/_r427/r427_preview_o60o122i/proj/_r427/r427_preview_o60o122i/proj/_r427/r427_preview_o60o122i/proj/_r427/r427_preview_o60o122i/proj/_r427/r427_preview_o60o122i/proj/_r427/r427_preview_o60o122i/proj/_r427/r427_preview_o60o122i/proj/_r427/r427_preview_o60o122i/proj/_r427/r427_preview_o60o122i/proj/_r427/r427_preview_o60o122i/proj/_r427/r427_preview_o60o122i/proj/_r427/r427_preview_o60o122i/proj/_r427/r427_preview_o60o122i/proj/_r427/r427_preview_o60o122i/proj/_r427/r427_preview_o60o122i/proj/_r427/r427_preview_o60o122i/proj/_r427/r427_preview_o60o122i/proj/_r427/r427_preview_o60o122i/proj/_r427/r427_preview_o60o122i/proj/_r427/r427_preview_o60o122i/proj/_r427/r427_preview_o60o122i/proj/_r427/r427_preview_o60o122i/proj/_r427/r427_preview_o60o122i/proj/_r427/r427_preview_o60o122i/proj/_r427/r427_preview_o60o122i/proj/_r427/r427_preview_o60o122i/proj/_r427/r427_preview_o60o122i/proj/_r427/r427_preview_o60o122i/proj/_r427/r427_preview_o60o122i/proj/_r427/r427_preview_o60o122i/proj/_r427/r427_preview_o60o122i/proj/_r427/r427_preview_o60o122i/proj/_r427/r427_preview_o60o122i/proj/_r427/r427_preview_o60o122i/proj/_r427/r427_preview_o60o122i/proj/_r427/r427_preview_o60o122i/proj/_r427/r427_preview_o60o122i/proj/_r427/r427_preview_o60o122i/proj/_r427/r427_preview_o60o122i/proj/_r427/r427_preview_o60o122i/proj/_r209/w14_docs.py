# -*- coding: utf-8 -*-
"""R209 第十一段四件套落盘：wx 独占备份 -> 断言旧 sha256/CR -> 一次写入 -> 回读校验。"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BAS=ROOT+'/R17_LEAD_BASELINE'
TS=time.strftime('%Y%m%d_%H%M%S')
FILES={
 'common':ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',
 'goal':ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',
 'lock':ROOT+'/lead/LEAD_LOCK',
 'board':ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',
}
EXPECT={'common':(2140476,1081),'goal':(5586919,337),'lock':(1654806,137),'board':(79590,0)}

SEC_COMMON = """
## 2.248 · R209 第十一段（2026-11-29）· 容器 vtable 三项订正：409 张表 slot0 全互异（推翻「24 张共用 slot0」）+ 线性定体对 4/7 槽截断（七槽真值 24/31/73/18/23/10/4）+ 三模板槽址共享拓扑 + 0x67b8xx 三装载器定位

**A1. 🔴 409 张容器表 slot0 地址全互异（推翻 QZP6 的「24 张共用 slot0」）。** 以 `vfptr-4=COL`、`dword[COL]==0`、`dword[COL+0xc]=TD`、`TD+8` 起 C 串前缀 `. ?AV` 为判据，全 `.rdata`/`.data` 4 字节对齐扫描得 **1216 槽 / 1212 distinct COL**；按 RTTI 前缀 `. ?AV?$TypeList@|VectorClass@|DynamicVectorClass@` 锚定得容器表 **409** 张（VC **200** / DVC **195** / TL **14**）。409 张表的 slot0 地址 **两两互不相同**：`distinct_slot0 = 409`、`共用 slot0 分组数 = 0`、`分组内表数 = 0`（反控：`distinct_slot0 != 385`；`不存在任何 count>=2 的 slot0`）。主会话 `_r209/n2_probe.py` 与跨家族审计 **#647** 两条独立实现同值。⇒ QZP6 原文「409 表只对应 **385** 个不同 slot0 ⇒ **24 张表共用 slot0**」**作废**：385 / 24 是「slot0 属 73 B 同构族的表数」与「不属于该族的表数」，被错记成「不同 slot0 数」。⇒ **「家族成员数由元素析构平凡性决定」这一因果表述同样作废**——族成员数只由「该表的元素析构是否平凡」决定是否落入 73 B 模板，与表间接不共享任何代码地址。

**A2. 24 张族外表的结构 = 10 组 VC/DVC 配对 + 4 张 Hash 系 DVC。** 24 张按元素类型两两配对：**10 组 VC/DVC 同元素类型配对（20 张）**，余 **4 张**为 `DynamicVectorClass<HashObject<...>>` 单侧（`0x7ed520`/`0x7ed540`/`0x7ef770`/`0x7f042c`）。把 ≥5 位立即数抹成占位符后，**9/10 组配对的 slot0 逐条相同**；唯一例外 = `USubzoneTrackingStruct`（VC `0x7ed500` slot0 `0x58a470` **58 条 / 144 B**，DVC `0x7ed4a0` slot0 `0x58a5b0` **45 条 / 120 B**）。24 个 slot0 的 CFG 体形状分布：`(26,74)×8 / (29,84)×8 / (42,101)×4 / (43,111)×2 / (45,120)×1 / (58,144)×1`，全部单 `ret 4`。

**A3. 🔴 线性定体对 4/7 槽截断（QZP2 七槽语义表的条数/跨度须订正）。** 以「从入口线性反汇编到**首个** `ret`」度量会把「向前越过首 `ret` 的分支」之后的代码整段丢掉。基准表 `0x7eac28`（VectorClass of `PBVInfantryTypeClass`）：线性条数 **24/26/28/18/7/5/4**、跨度 **73/54/69/39/14/12/13**；改用 **CFG 覆盖**（越界前向跳转目标继续展开）后为 **24/31/73/18/23/10/4**、跨度 **73/62/174/39/51/27/13**。截断槽恰为 **slot1 / slot2 / slot4 / slot5**（反控：slot0 / slot3 / slot6 两种口径相等）。⇒ QZP2 的 slot1「26 条/54 B」、slot2「28 条/69 B」、slot4「7 条/14 B」、slot5「5 条/12 B」**四条全部是截断值**，订正为 **31/62、73/174、23/51、10/27**。审计 **#647** 独立复算同值（`CFG counts [24,31,73,18,23,10,4]`）。

**A4. slot4 真语义（订正 QZP2「只碰 +0xc」）。** `0x512d60` 真体 **23 条 / 51 B / 2×`ret 4`**：先 `mov al,byte[ecx+0xc]` 作门（为 0 ⇒ `xor eax,eax` 早退），非零则 `mov edx,[ecx+8]` 取 Count、按 `[ecx+4]` Items 线性查 `*arg`，命中返回下标、未命中 `or eax,0xffffffff` 返回 **-1**。⇒ slot4 = **find / indexOf**，不是「只碰 +0xc 的守卫」；其门字段是 `+0xc IsInitialized`。

**A5. 三模板字段布局归属：`+0x10` = Capacity 只出现在 DVC/TL。** 逐槽 this 偏移读写面（`esi/edi/ecx` 基址）实测：VC `0x7eac28` 七槽对 **`+0x10` 零访问**；DVC `0x7eac88` 与 TL `0x7eac08` 在 **slot2 写、slot3 清 0、slot4 读**（`slot2` 末段 `mov eax,[esi+8]; mov ecx,[esi+0x10]; cmp; jge; mov [esi+0x10],eax` = 把 Capacity 收敛到 Count；`slot3` `mov [esi+0x10],0`；`slot4` 以 `+0x10` 作循环上界）。构造器侧：VC 版 `0x5138f0` 写集 **{+4,+8,+0xc,+0xd}**、`ret 8`；DVC 版 `0x513190` 写集 **{+4,+8,+0xc,+0xd,+0x10,+0x14}**、`mov dword[esi+0x14],0xa`、`mov dword[esi+0x10],0`、`ret 8`。⇒ **`+0x10` = Capacity / `+0x14` = GrowthStep(=0x0a)**，仅 DynamicVectorClass 层有；`+0xc IsInitialized`、`+0xd IsAllocated`、`+4 Items`、`+8 Count` 为三层共有（与 QZN7 对 `0x8b4120` 的字段语义一致，第 2 次独立复现）。

**A6. 三模板槽址共享拓扑（409 表 × 7 槽，逐槽 distinct 地址数）。** `slot0=409 / slot1=200 / slot2=396 / slot3=396 / slot4=396 / slot5=396 / slot6=200`。配对口径：**VC↔DVC 195 对**，仅 **slot1、slot6** 同址（其余 5 槽异址）；**DVC↔TL 13 对**，**slot1..slot6 六个槽全同址、slot0 异址**；**VC↔TL 14 对**，仅 slot1、slot6 同址。⇒ 三层链的函数共享结构：slot1（`+8` Count 逐元素相等比较）与 slot6（`operator[]`，`[ecx+4]+[ecx*4]`、**零边界检查**）三层共用；**DVC 与 TL 在 slot2/3/4 完全同址**（同一份代码），**VC 在这三槽是独立实现**（无 `+0x10`）。这解释了 `+0x10` 只被 DVC/TL 访问：容量字段的维护代码只在 DVC 及以上。

**A7. 14 组 TL/VC 同元素类型配对逐槽差异（钉死审计 #647 的 A6 PARTIAL）。** 归一化口径 = 抹 ≥5 位立即数 + 位置对齐差（`不同位数 + 长度差`）；第二口径 = LCS 编辑距。**13/14 组**：`pos = [0,0,47,14,23,0,0]`、`lcs = [0,0,22,1,10,0,0]`；**唯一例外 = `VRGBClass`**（TL `0x7e4e58` / VC `0x7e4e38`）`pos = [0,0,53,14,35,0,0]`、`lcs = [0,0,22,1,12,0,0]`（该对 slot1 为 46 条、slot2 为 105 条、slot6 为 14 条/`ret 8`，是元素类型带非平凡析构导致的放大）。⇒ 结论须收窄为「**除 RgbClass 外的 13 组**」；差异恒只在 slot2 / slot3 / slot4，且 TypeList 侧多出 `+0x10` 维护（slot3 `mov dword[esi+0x10],ebx`、slot2 末段 clamp），与 A6 的地址共享关系一致。

**A8. `0x67b8xx` 三装载器定位（QZO14① 结案）。** `0x67bb10` / `0x67b8f0` / `0x67b720`：CFG 覆盖 **148 条 / 464 B / 2×`ret 0xc`**（线性 99 条 / 318 B ⇒ A3 同类截断）。三者体完全同构，各自绑定一条独立流水线：**解析器** `0x524cb0` / `0x41cef0` / `0x7480d0`；**VC 构造器** `0x5138f0` / `0x513990` / `0x513940`；**赋值算子** `0x512bd0` / `0x513370` / `0x512fa0`；**slot1 表项** `[0x7eac34]` → `0x512d30`、`[0x7eac74]` → `0x5134d0`、`[0x7eac54]` → `0x513100`（三处均 `+0xc` 偏移，即 VC 七槽的 slot3）。直接 `call` 站点 **6 / 1 / 1**（调用者全在 `0x66f7xx..0x670xxx`，如 `0x66fa31`→`0x67bb10`、`0x66f9e4`→`0x67b8f0`、`0x66fa60`→`0x67b720`）。⇒ 三者 = **把 INI 键列表解析成「类型名 → 指针」并把结果写回容器**的三条同构装载器，分别对应 Aircraft / Infantry / Unit 三族。

**A9. 三宿主不是虚函数，`0x67b720` 是 `.data` 函数入口序列表的第 4200 项。** 三宿主不出现在 **1216** 个 `. ?AV` 槽中的任何一个（`所有 AV 表 × 全槽 ∩ 三宿主 = 空`），且 `0x67bb10` / `0x67b8f0` 在 `.text` 里的 imm32 引用数 **0**（`0x67b720` 的唯一 imm32 引用是 `.data` 表项本身，见下）。`0x67b720` 恰为 `.data` **`0x86e0d8`..`0x874cdc`** 这条 **6914 项 / 27656 B** `.text` 指针串的 **index 4200**（表项地址 `0x872278`）。该串：严格单调递增、步长 **515..683**、首 `0x4012a9`、尾 `0x7e0e1b`、**每项都指向 `.text`**、串两侧紧邻值 `0x00400fff` / `0x007e101f` **均非 `.text`**（边界反控）；串内**不含**任何 House 容器算子（`0x512bd0`/`0x512fa0`/`0x513370`/`0x511850`/`0x5116a0`/`0x5138f0`/`0x513190`/`0x512dc0` 全部不在串内）。⇒ 它是 `.data` 里的**函数入口序列表**（近似「按地址排序的入口清单」），不是跳转表；`0x67b720` 因此是一张表的成员而非虚函数。

**A10. 三赋值算子真体（订正 QZO1「42 条」的口径）。** `0x512bd0` / `0x512fa0` / `0x513370`：CFG 覆盖 **42 条 / 108 B / 2×`ret 4`**，线性 **36 条 / 90 B**（截断 6 条）。抹立即数后三体**逐条完全相同**（两两差异 0）。⇒ QZO1 的「42 条 / 108 B」是 CFG 口径、**不是线性口径**，两口径须双标。

**A11. 判据与跨家族。** `_r209/m69_suite.py` **61 断言 0 FAIL**（16 反控）+ `_r209/m70_suite.py` **45 断言 0 FAIL**（10 反控）+ `_r209/m71_suite.py` **27 断言 0 FAIL**（9 反控）；合计 **133 断言 / 35 反控 / 0 FAIL**。执行员 **#646**（hy4 / 19 回合 / **3.50 min** / 无 OVERTIME / succeeded）产出 `_r209/exec_67b8.json`；跨家族审计 **#647**（deepseek / 29 回合 / **5.40 min** / 无 OVERTIME / succeeded）7 项 **TRUE 6 / PARTIAL 1 / FALSE 0 / CANNOT-VERIFY 0**，其 A6 口径问题由主会话 `n19_tl14.py` 独立复算并采纳（即 A7）。

**A12. 自错 4 条 0 进结论。** **E1**：QZP6「24 张表面共用 slot0」**作废**（实测 distinct slot0 = 409、共用分组 0）。**E2**：QZP2 七槽表中的 slot1/2/4/5 条数与跨度为**线性截断值**，订正为 31/62、73/174、23/51、10/27。**E3**：QZO1「42 条 / 108 B」未标口径，实测为 CFG 口径（线性 36/90）。**E4**：本轮初稿断言「三宿主都调用 `0x512fa0`」是错的，实测三宿主各调自己的赋值算子（`0x512bd0` / `0x513370` / `0x512fa0`），已在 `m70` 改为 `V5.each_calls_own_assign` 并加 `neg_assign_not_shared`。

**A13. 未取得。** ① `0x86e0d8` 这条 6914 项入口序列的**生成者与消费者**（谁写它、谁按 index 取它）未定位；② `.data` 里是否还存在**其它**同类等步长入口序列（本轮只刻画了含 `0x67b720` 的这一条）；③ 三装载器的宿主类（调用者 `0x66f7xx..0x670xxx` 段的类归属；`esi+0xcc8` / `+0xd1c` / `+0x1194` / `+0xbe4` 四个偏移的类归属未定）；④ `USubzoneTrackingStruct` 的 VC/DVC slot0 为何不同构（58 vs 45 条）未解。
"""

SEC_GOAL = """
## §1298 · R209 第十一段（2026-11-29）· 容器 vtable 三项订正（409 表 slot0 全互异 / 七槽真值 24·31·73·18·23·10·4 / 槽址共享拓扑 VC-DVC-TL）+ 0x67b8xx 三装载器定位 + `.data` 6914 项入口序列

- **🔴 订正一（推翻上一段结论）**：409 张容器表（VC 200 / DVC 195 / TL 14）的 slot0 地址**两两互不相同**（`distinct=409`、共用分组 `0`）；上一段「409 表只对应 385 个不同 slot0 ⇒ 24 张表面共用 slot0 ⇒ 家族成员数由元素析构平凡性决定」**作废**。385/24 实为「slot0 属 73 B 同构族的表数 / 不属于的表数」。主会话与审计 #647 两条独立实现同值。
- **🔴 订正二**：七槽语义表的条数/跨度对 **slot1/2/4/5** 是「线性到首个 `ret`」的**截断值**。基准 `0x7eac28` 真值（CFG 覆盖）= **24/31/73/18/23/10/4 条**、跨度 **73/62/174/39/51/27/13 B**（旧值 26/54、28/69、7/14、5/12 作废）。**slot4 真语义 = find/indexOf**（门 `+0xc` → 按 `+8` Count 在 `+4` Items 线性查 `*arg` → 未命中返回 **-1**），不是「只碰 +0xc」。
- **🔴 订正三**：`0x512bd0`/`0x512fa0`/`0x513370` 的「42 条 / 108 B」是 **CFG 口径**（线性 36 条 / 90 B），三体抹立即数后逐条相同。
- **新事实（`+0x10` = Capacity 的类归属）**：VC `0x7eac28` 七槽对 `+0x10` **零访问**；DVC `0x7eac88` 与 TL `0x7eac08` 在 slot2 收敛、slot3 清 0、slot4 读取。构造器 `0x5138f0`(VC) 写 `{+4,+8,+0xc,+0xd}`、`0x513190`(DVC) 另写 `+0x10=0`、`+0x14=0xa`。⇒ `+0x10 Capacity` / `+0x14 GrowthStep` 仅 DynamicVectorClass 层存在；`+0xc IsInitialized` / `+0xd IsAllocated` / `+4 Items` / `+8 Count` 三层共有（与 `0x8b4120` 字段语义第 2 次独立复现一致）。
- **新事实（槽址共享拓扑）**：逐槽 distinct 地址 = `409 / 200 / 396 / 396 / 396 / 396 / 200`。VC↔DVC **195 对**仅 slot1、slot6 同址；DVC↔TL **13 对** slot1..6 **六槽全同址**、slot0 异址；VC↔TL **14 对**仅 slot1、slot6 同址。⇒ slot1（`+8` Count 逐元素比较）与 slot6（`operator[]`，零边界检查）三层共用；slot2/3/4 由 DVC 与 TL 共享一份代码、VC 另有独立实现。
- **新事实（14 组 TL/VC 配对差异）**：13 组 `pos=[0,0,47,14,23,0,0]` / `lcs=[0,0,22,1,10,0,0]`；**唯一例外 `VRGBClass`**（TL `0x7e4e58` / VC `0x7e4e38`）`pos=[0,0,53,14,35,0,0]`。⇒ 差异恒只在 slot2/3/4，TypeList 侧多出 `+0x10` 维护。
- **新事实（QZO14① 结案）**：`0x67bb10`/`0x67b8f0`/`0x67b720` 三装载器 **CFG 148 条 / 464 B / 2×`ret 0xc`**，体同构，各绑定一条流水线：解析器 `0x524cb0`/`0x41cef0`/`0x7480d0`、VC 构造器 `0x5138f0`/`0x513990`/`0x513940`、赋值算子 `0x512bd0`/`0x513370`/`0x512fa0`、slot1 表项 `[0x7eac34]`/`[0x7eac74]`/`[0x7eac54]`（→ `0x512d30`/`0x5134d0`/`0x513100`）；直接 `call` 站点 **6/1/1**（调用者 `0x66f7xx..0x670xxx`）。⇒ 分别对应 Aircraft / Infantry / Unit 三族的「INI 键名 → 类型指针 → 写回容器」装载器。
- **新事实（三宿主身份）**：三者不在 **1216** 个 `. ?AV` 槽中的任何一个；`0x67bb10`/`0x67b8f0` 在 `.text` 的 imm32 引用 **0**。`0x67b720` 是 `.data` 指针串 **`0x86e0d8`..`0x874cdc`**（**6914 项 / 27656 B**）的 **index 4200**（表项 `0x872278`）；该串严格单调、步长 515..683、首 `0x4012a9` 尾 `0x7e0e1b`、全部指向 `.text`、串外两侧 `0x00400fff`/`0x007e101f` 非 `.text`、串内不含任何 House 容器算子 ⇒ **`.data` 里的函数入口序列表**，不是跳转表。
- **判据与跨家族**：`_r209/m69` **61** + `m70` **45** + `m71` **27** = **133 断言 / 35 反控 / 0 FAIL**。执行员 **#646**（hy4 / 19 回合 / 3.50 min / 无 OVERTIME / succeeded）；审计 **#647**（deepseek / 29 回合 / 5.40 min / 无 OVERTIME / succeeded）**TRUE 6 / PARTIAL 1 / FALSE 0 / CANNOT 0**，PARTIAL（A6 度量口径）由主会话 `n19_tl14.py` 独立复算采纳并收窄为「除 RgbClass 外的 13 组」。
- **自错 4 条 0 进结论**：E1（QZP6 共用 slot0 → 实 409 全互异）、E2（七槽 4 条截断值）、E3（赋值算子未标口径）、E4（误判三宿主共调 `0x512fa0` → 实各调自己的）。
- **未取得**：① `0x86e0d8` 序列的生成者/消费者；② `.data` 是否还有其它同类等步长入口序列；③ 三装载器调用者 `0x66f7xx..0x670xxx` 段的类归属与 `+0xcc8`/`+0xd1c`/`+0x1194`/`+0xbe4` 四偏移归属；④ `USubzoneTrackingStruct` 的 VC/DVC slot0 为何不同构（58 vs 45 条）。
"""

SEC_LOCK = """
═════════════════════════════════════════════════════════════════════════════
QZQ · R209 第十一段（2026-11-29）· 409 表 slot0 全互异（推翻 24 表共用）+ 七槽真值 24·31·73·18·23·10·4（4 槽截断订正）+ 槽址共享拓扑 + 0x67b8xx 三装载器与 .data 6914 项入口序列
═════════════════════════════════════════════════════════════════════════════

**QZQ1. 🔴 slot0 全互异.** 容器表 **409**（VC 200 / DVC 195 / TL 14），`distinct_slot0 = 409`、**共用分组 0**（反控 `!=385`、无 `count>=2` 的 slot0）。QZP6「409 表只对应 385 个不同 slot0 ⇒ 24 张共用」**作废**；385/24 = 族内/族外表数。

**QZQ2. 24 张族外表.** = **10 组 VC/DVC 配对（20 张）+ 4 张 Hash 系 DVC**（`0x7ed520`/`0x7ed540`/`0x7ef770`/`0x7f042c`）。抹 ≥5 位立即数后 **9/10 组 slot0 逐条相同**；唯一例外 `USubzoneTrackingStruct`（VC `0x58a470` **58 条/144 B**、DVC `0x58a5b0` **45 条/120 B**）。形状分布 `(26,74)×8 /(29,84)×8 /(42,101)×4 /(43,111)×2 /(45,120)×1 /(58,144)×1`。

**QZQ3. 🔴 线性定体截断订正.** 基准 `0x7eac28`：线性 **24/26/28/18/7/5/4**（跨 73/54/69/39/14/12/13）→ CFG 覆盖 **24/31/73/18/23/10/4**（跨 73/62/174/39/51/27/13）。截断槽恰 **slot1/2/4/5**（反控 slot0/3/6 相等）。QZP2 四条作废。

**QZQ4. slot4 真语义.** `0x512d60` **23 条/51 B/2×`ret 4`** = **find/indexOf**：门 `byte[+0xc]` → `[+8]` Count 作界在 `[+4]` Items 线性查 `*arg` → 未命中 `or eax,0xffffffff`（**-1**）。

**QZQ5. `+0x10` = Capacity 的类归属.** VC 七槽对 `+0x10` **零访问**；DVC/TL 在 **slot2 收敛（`cmp; jge; mov [esi+0x10],eax`）、slot3 清 0、slot4 读**。构造器 `0x5138f0`(VC) 写 `{+4,+8,+0xc,+0xd}`、`0x513190`(DVC) 另写 `+0x14=0xa`、`+0x10=0`，均 `ret 8`。⇒ `+0x10 Capacity`/`+0x14 GrowthStep` 仅 DVC 层有；`+4/+8/+0xc/+0xd` 三层共有（`0x8b4120` 字段语义第 2 次独立复现）。

**QZQ6. 槽址共享拓扑.** 逐槽 distinct 地址 **409/200/396/396/396/396/200**。VC↔DVC **195 对** 仅 slot1、slot6 同址；DVC↔TL **13 对** slot1..6 **六槽全同址**、slot0 异址；VC↔TL **14 对** 仅 slot1、slot6 同址。⇒ slot1（`+8` 逐元素比较）与 slot6（`operator[]`，零边界检查）三层共用；slot2/3/4 由 **DVC 与 TL 共享同一份代码**、VC 独立实现。

**QZQ7. 14 组 TL/VC 配对差异.** 13 组 `pos=[0,0,47,14,23,0,0]` / `lcs=[0,0,22,1,10,0,0]`；**唯一例外 `VRGBClass`**（TL `0x7e4e58`/VC `0x7e4e38`）`pos=[0,0,53,14,35,0,0]`（该对 slot1 46 条/slot2 105 条/slot6 14 条 `ret 8`）。差异恒只在 slot2/3/4；TypeList 侧多出 `+0x10` 维护。

**QZQ8. 0x67b8xx 三装载器（QZO14① 结案）.** `0x67bb10`/`0x67b8f0`/`0x67b720` **CFG 148 条/464 B/2×`ret 0xc`**（线性 99/318）。各绑定：解析器 `0x524cb0`/`0x41cef0`/`0x7480d0`；VC 构造器 `0x5138f0`/`0x513990`/`0x513940`；赋值算子 `0x512bd0`/`0x513370`/`0x512fa0`；slot1 表项 `[0x7eac34]`→`0x512d30`/`[0x7eac74]`→`0x5134d0`/`[0x7eac54]`→`0x513100`（均为 VC 表 `+0xc` 即 slot3）。直接 `call` 站点 **6/1/1**（`0x66fa31`/`0x66f9e4`/`0x66fa60` 等，均在 `0x66f7xx..0x670xxx`）。⇒ Aircraft / Infantry / Unit 三族装载器。

**QZQ9. 三宿主身份 + `.data` 入口序列.** 三者**不在** 1216 个 `. ?AV` 槽任一；`0x67bb10`/`0x67b8f0` 的 `.text` imm32 引用 **0**。`0x67b720` = `.data` 串 **`0x86e0d8`..`0x874cdc`**（**6914 项/27656 B**）的 **index 4200**（表项 `0x872278`）：严格单调、步长 **515..683**、首 `0x4012a9` 尾 `0x7e0e1b`、全指向 `.text`、串外 `0x00400fff`/`0x007e101f` 非 `.text`、串内**不含**任何 House 容器算子（8 个算子逐个反控）⇒ **函数入口序列表**，不是跳转表。

**QZQ10. 三赋值算子口径.** `0x512bd0`/`0x512fa0`/`0x513370` **CFG 42 条/108 B/2×`ret 4`**、线性 **36 条/90 B**；抹立即数后三体逐条相同（差异 0）。QZO1 的「42 条」为 CFG 口径，须双标。

**QZQ11. 自错 4 条 0 进结论.** E1（QZP6 共用 slot0 → 实 409 全互异）；E2（七槽 4 条截断值）；E3（赋值算子未标口径）；E4（误判三宿主共调 `0x512fa0` → 实各调自己的，`m70 V5.each_calls_own_assign` + `neg_assign_not_shared`）。

**QZQ12. 判据与跨家族.** `_r209/m69` **61**（16 反控）+ `m70` **45**（10 反控）+ `m71` **27**（9 反控）= **133 断言/35 反控/0 FAIL**。exec **#646**（hy4 / 19 回合 / **3.50′** / 无 OVERTIME / succeeded）；审计 **#647**（deepseek / 29 回合 / **5.40′** / 无 OVERTIME / succeeded）**TRUE 6 / PARTIAL 1 / FALSE 0 / CANNOT 0**，A6 口径由主会话 `n19_tl14.py` 复算采纳。

**QZQ13. 资源纪律.** 全程未对整段 `.text` 开 `md.detail=True`；所有定体走 `disasm(...count=1)` 递归 + CFG 覆盖（越界前向跳转目标入队）；一次 `.data` 全串 imm32 反查改为单遍窗口解包；一个慢速脚本按**精确 PID** 终止（未用 `pkill`），收口前确认无孤儿进程。`gamemd.exe` sha256 前缀 `73201cc0…3476`。

**QZQ14. 未取得.** ① `0x86e0d8` 序列的生成者与消费者；② `.data` 其它同类等步长入口序列；③ 三装载器调用者 `0x66f7xx..0x670xxx` 段的类归属与 `+0xcc8`/`+0xd1c`/`+0x1194`/`+0xbe4` 四偏移归属；④ `USubzoneTrackingStruct` 的 VC/DVC slot0 为何不同构。
"""

SEC_BOARD = """
## 🟢 R17 第 209 轮 · 第十一段（2026-11-29）· 容器 vtable 三项订正：409 表 slot0 全互异（推翻「24 张共用 slot0」）+ 七槽真值 24·31·73·18·23·10·4（4 槽线性截断订正）+ 三模板槽址共享拓扑 + 0x67b8xx 三装载器与 .data 6914 项入口序列

**取得（新事实 6 条 + 订正 4 条）.** ① 🔴 **409 张容器表 slot0 地址全互异**：`distinct_slot0=409`、共用分组 **0**（反控 `!=385`、无 `count>=2` 的 slot0）；主会话与审计 #647 两条独立实现同值 ⇒ 上一段「409 表只对应 385 个不同 slot0 ⇒ 24 张表面共用 slot0 ⇒ 家族成员数由元素析构平凡性决定」**作废**（385/24 实为族内/族外表数）。② **24 张族外表结构** = 10 组 VC/DVC 配对（20 张）+ 4 张 Hash 系 DVC；抹 ≥5 位立即数后 **9/10 组 slot0 逐条相同**，唯一例外 `USubzoneTrackingStruct`（VC `0x58a470` 58 条/144 B、DVC `0x58a5b0` 45 条/120 B）。③ 🔴 **七槽真值（CFG 覆盖）**：基准 `0x7eac28` 线性 **24/26/28/18/7/5/4**（跨 73/54/69/39/14/12/13）→ 真值 **24/31/73/18/23/10/4**（跨 73/62/174/39/51/27/13），截断槽恰 **slot1/2/4/5**。④ **slot4 真语义 = find/indexOf**（门 `byte[+0xc]` → `[+8]` Count 在 `[+4]` Items 线性查 `*arg` → 未命中 `or eax,-1`），23 条/51 B。⑤ **`+0x10` = Capacity 的类归属**：VC 七槽零访问；DVC/TL 在 slot2 收敛、slot3 清 0、slot4 读取；构造器 `0x5138f0`(VC) 写 `{+4,+8,+0xc,+0xd}`、`0x513190`(DVC) 另写 `+0x14=0xa`/`+0x10=0` ⇒ `+0x10/+0x14` 仅 DVC 层有（`0x8b4120` 字段语义第 2 次复现）。⑥ **槽址共享拓扑**：逐槽 distinct **409/200/396/396/396/396/200**；VC↔DVC 195 对仅 slot1、slot6 同址；DVC↔TL 13 对 slot1..6 **六槽全同址**；VC↔TL 14 对仅 slot1、slot6 同址 ⇒ slot2/3/4 由 DVC 与 TL 共享一份代码、VC 独立实现。⑦ **14 组 TL/VC 配对差异**：13 组 `pos=[0,0,47,14,23,0,0]`、`lcs=[0,0,22,1,10,0,0]`，唯一例外 `VRGBClass`（TL `0x7e4e58`/VC `0x7e4e38`）`pos=[0,0,53,14,35,0,0]`。⑧ **QZO14① 结案**：`0x67bb10`/`0x67b8f0`/`0x67b720` 三装载器 **CFG 148 条/464 B/2×`ret 0xc`**，各绑定解析器 `0x524cb0`/`0x41cef0`/`0x7480d0`、VC 构造器 `0x5138f0`/`0x513990`/`0x513940`、赋值算子 `0x512bd0`/`0x513370`/`0x512fa0`、slot1 表项 `[0x7eac34]`/`[0x7eac74]`/`[0x7eac54]`；直接 call **6/1/1** ⇒ Aircraft / Infantry / Unit 三族装载器。⑨ **三宿主身份**：不在 1216 个 `. ?AV` 槽任一；`0x67b720` = `.data` 串 `0x86e0d8`..`0x874cdc`（**6914 项/27656 B**）的 index **4200**（表项 `0x872278`）——严格单调、步长 515..683、首 `0x4012a9` 尾 `0x7e0e1b`、全指向 `.text`、串外两侧非 `.text`、串内不含任何 House 容器算子 ⇒ **函数入口序列表**。⑩ **三赋值算子** CFG 42 条/108 B（线性 36/90），三体抹立即数后逐条相同。

**订正 4 条.** **E1**：QZP6「24 张表共用 slot0」作废（实测 distinct 409、共用分组 0）。**E2**：QZP2 七槽表中 slot1/2/4/5 的条数与跨度是线性截断值，订正为 **31/62、73/174、23/51、10/27**。**E3**：QZO1「42 条/108 B」为 CFG 口径（线性 36/90），须双标。**E4**：本轮初稿误判「三宿主都调 `0x512fa0`」，实测各调自己的赋值算子，已改为 `V5.each_calls_own_assign` + `neg_assign_not_shared` 反控。

**判据与跨家族.** `_r209/m69_suite.py` **61 断言**（16 反控）+ `m70_suite.py` **45**（10 反控）+ `m71_suite.py` **27**（9 反控）= **133 断言 / 35 反控 / 0 FAIL**。执行员 **#646**（hy4 / 19 回合 / **3.50 min** / 无 OVERTIME / succeeded，产物 `_r209/exec_67b8.json`）；跨家族审计 **#647**（deepseek / 29 回合 / **5.40 min** / 无 OVERTIME / succeeded）**TRUE 6 / PARTIAL 1 / FALSE 0 / CANNOT-VERIFY 0**，其 A6 度量口径问题由主会话 `n19_tl14.py` 独立复算并采纳（收窄为「除 RgbClass 外的 13 组」）。

**纪律.** 全程未对整段 `.text` 开 `md.detail=True`；定体一律 `disasm(...count=1)` 递归 + CFG 覆盖（越界前向跳转目标入队）；`.data` 全串 imm32 反查改为单遍窗口解包；一个慢速脚本按**精确 PID** 终止（未用 `pkill`），收口前 `pgrep` 确认无孤儿进程。

**落盘.** R14_COMMON **§2.248** CR 保持 **1081**；GOAL **§1298** CR 保持 **337**；LEAD_LOCK **QZQ** CR 保持 **137**；本段 STATUS_BOARD CR 保持 **0**（开局 232 行 < 260，不触发归档，ARCH CR 保持 **2952**）。
"""

def sha(b): return hashlib.sha256(b).hexdigest()
# 1) 备份（wx 独占）
for k,p in FILES.items():
    db=open(p,'rb').read()
    by,cr=EXPECT[k]
    assert len(db)==by, (k,len(db),by)
    assert db.count(b'\r')==cr, (k,db.count(b'\r'),cr)
    b=BAS+'/'+os.path.basename(p)+'.before_r209s11_%s.bak'%TS
    with open(b,'xb') as f: f.write(db)
    print('backup',k,os.path.basename(b),len(db),sha(db)[:16])
# 2) 一次写入 + 回读
adds={'common':SEC_COMMON,'goal':SEC_GOAL,'lock':SEC_LOCK,'board':SEC_BOARD}
CRS={'common':1081,'goal':337,'lock':137,'board':0}
for k,p in FILES.items():
    db=open(p,'rb').read()
    new=db+adds[k].encode('utf-8')
    assert b'\r' not in new[len(db):], 'CR leaked into appended text: '+k
    with open(p,'wb') as f: f.write(new)
    rb=open(p,'rb').read()
    print('%s %d -> %d  CR=%d  LF=%d  sha=%s'%(k,len(db),len(rb),rb.count(b'\r'),rb.count(b'\n'),sha(rb)[:16]))
    assert rb==new
    assert rb.count(b'\r')==CRS[k], (k,rb.count(b'\r'))
print('BOARD lines',open(FILES['board'],'rb').read().count(b'\n'))
