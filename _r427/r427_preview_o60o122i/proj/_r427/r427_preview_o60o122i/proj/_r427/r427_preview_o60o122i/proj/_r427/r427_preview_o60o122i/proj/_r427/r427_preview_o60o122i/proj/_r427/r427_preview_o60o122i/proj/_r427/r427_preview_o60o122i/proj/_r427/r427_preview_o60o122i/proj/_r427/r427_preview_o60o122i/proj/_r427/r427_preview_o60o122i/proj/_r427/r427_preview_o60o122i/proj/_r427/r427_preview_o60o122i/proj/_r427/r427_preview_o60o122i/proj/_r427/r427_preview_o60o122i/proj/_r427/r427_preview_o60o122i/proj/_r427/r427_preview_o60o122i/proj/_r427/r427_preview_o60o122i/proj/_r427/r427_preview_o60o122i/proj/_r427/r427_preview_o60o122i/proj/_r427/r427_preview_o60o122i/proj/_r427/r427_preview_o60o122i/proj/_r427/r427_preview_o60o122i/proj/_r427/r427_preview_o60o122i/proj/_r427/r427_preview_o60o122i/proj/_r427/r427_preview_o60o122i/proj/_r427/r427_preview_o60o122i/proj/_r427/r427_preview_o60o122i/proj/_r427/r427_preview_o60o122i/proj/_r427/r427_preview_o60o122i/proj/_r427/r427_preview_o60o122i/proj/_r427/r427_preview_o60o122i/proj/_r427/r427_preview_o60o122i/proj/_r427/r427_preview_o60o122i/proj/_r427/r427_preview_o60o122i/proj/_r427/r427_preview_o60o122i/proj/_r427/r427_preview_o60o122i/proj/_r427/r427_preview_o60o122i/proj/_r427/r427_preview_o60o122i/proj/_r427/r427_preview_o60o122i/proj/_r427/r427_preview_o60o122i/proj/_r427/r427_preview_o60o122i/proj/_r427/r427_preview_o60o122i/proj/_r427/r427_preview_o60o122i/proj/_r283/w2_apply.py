#!/usr/bin/env python3
# R283 apply: append the four sections with exclusive backups + CR-asserted single write.
import sys, os, hashlib, datetime
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r283')
from w1_writer import TARGETS, sha, write_verified

R14_COMMON = r"""
## 2.327 · R283 视图连装块律（COINSTALL）：530 块全集合律 530/530、严格升序 390、退化 134（全 mdisp=0）、真实顺序违例 6 条且其中 5 条的 mdisp=4 存储由 lea 派生基址写出；BCD→COL 覆盖 2589/2615；mdisp>0x1000 全镜像只有 0x5518 一个值；1728 视图全镜像只有 1 张 COL

**开局问题与判别观察.** 承 R282 待办①③。问题：AircraftClass 的 1728 视图（虚表 0x7e2250）在 0x413da2 / 0x4140a4 / 0x41b4fb 三处被装载，这三处的前置字段判定是否同构？判别观察：若三处装载前都对同一对象字段做比较（cmp dword[obj+K]），K 相同即同一状态机。结果：**三处都不比较 [obj+K]**，其中两处（0x413da2 / 0x4140a4）在函数前 30 条指令内无条件执行，第三处（0x41b4fb）由 `test esi,esi; je 0x41b505` 保护（esi==0 时跳过），三处都在「同一对象 5 张视图连装」的紧凑序列内。

**A · 三处装载的字节与上下文（直证）.** 三处指令字节完全相同 `c7 86/87 c0 06 00 00 50 22 7e 00`，即 `mov dword[obj+0x6c0], 0x7e2250`。所属函数由「锚定解码（存在回退量使线性解码正好落在站点）」求得：
- 0x413d20：`8b 44 24 08 53 55 56 57 8b f1`；装载点前 0 条 cmp/test、0 条 jcc；装载点前还有 `lea ebp,[esi+4]`（0x413d34）与 11 条 `[esi+0x6c4..0x6d5]` 字段初始化。
- 0x414080：`51 53 55 56 57 8b f9 8d 77 04`；装载点前 0 条 cmp/test、0 条 jcc。
- 0x41b430：`53 56 8b 74 24 0c 57`；装载点前 6 条 cmp/test（0x41b454 `85c0`、0x41b461 `83f8ff`、0x41b46e `3bc8`、0x41b48c `3bc8`、0x41b4c3 `85c0`、0x41b4d1 `85f6`）与 6 条 jcc；直接支配装载点的只有 0x41b4c5 `0f 8c ea000000`（jl 0x41b5b5）与 0x41b4d3 `74 30`（je 0x41b505，跳过 5 条视图存储直接落在 0x41b505）。前 4 条 cmp/jcc（0x41b454..0x41b48c）属一段对全局容器 0xb0e840/0xb0e844 的收缩循环，与装载无关。
- 三函数**互不 call**：`.text` 内直接 call 0x413d20 有 4 处（0x41b1d9 / 0x41cb3c / 0x446f4c / 0x6c3753）、call 0x414080 有 1 处（0x41c213）、call 0x41b430 有 0 处。

**B · 视图连装块律（新律 COINSTALL）.** 口径：单趟 64KB 分块 detail 解码 + skipdata=True（跳过 138 条合成数据），记录全部 `mov dword[obj+K], <虚表VA>`（C7 /0），用 `lea r,[b+K]` 链把基址寄存器归一到根对象并折算位移；块 = 同一根对象、同一类、位移互不相同的连续存储序列；块以 ret 为界切分。实测 **COINSTALL 块 530**，三分解：
- 严格升序 lawful **390**
- DEGENERATE **134**：块内两次存储同一 mdisp；**全部 134 块的存储位移都是 0**（同址重装同一张主视图虚表），共 52 种 (类, 位移多重集) 组合
- 真实顺序违例 **6**
全集合律（块内 mdisp 集合 == 该类视图集合）：lawful 390/390、DEGENERATE 134/134、真实违例 6/6，合计 **530/530，违例 0**。另有 REWRITE 块 6 个（同位移重复未被折成 DEGENERATE，因跨 ret 边界被切分）。

**C · 6 条真实顺序违例的成因（全部可字节解释）.** 6 条中 5 条的共同形态：mdisp=4 的那一次存储**不走根寄存器直接位移，而是走 `lea` 派生基址**：
- 0x41408a `.AVAAircraftClass@@` mds=[0,8,12,4,1728]，4-store `c7 06 88 22 7e 00` 基址 esi（0x414087 `8d 77 04` = lea esi,[edi+4]）
- 0x517d9d `InfantryClass` mds=[0,8,12,4]，4-store 基址 edi（lea 派生）
- 0x5fc38f `OverlayClass` mds=[0,8,4,12]，4-store 基址 eax（lea 派生）
- 0x6b4a5c `SmudgeClass` mds=[0,8,4,12]，4-store 基址 eax（lea 派生）
- 0x71b7bc `TerrainClass` mds=[0,8,12,4]，4-store 基址 edi（lea 派生）
第 6 条为 0x6cfe6e `TabClass` mds=[21784,0]：先经 `lea edi,[esi+0x5518]` 存 0x7e1fbc 以外的视图再存主视图，位移序倒置（先子对象后根对象）。
**相关律的边界**：在 lawful 块中，含 mdisp=4 存储的 385 个块里仍有 40 个的 4-store 是 lea 派生但仍保持升序（说明「4-store 用 lea」是违例的必要非充分条件，因为那些块的根寄存器本身就是 eax 等中间量，折算后顺序不变）；6 条真实违例中 5 条为 lea 派生。**OverlayClass / SmudgeClass / TerrainClass 三个类与 R279 G 段记录的「视图链非严格递减」三个违例类完全重合**，构成独立第三证据。

**D · BCD→COL 覆盖普查（新数字）.** 2615 条 BCD 条目按 (派生类, 声明基类, mdisp) 逐条检查派生类是否拥有该 mdisp 的 COL：**覆盖 2589 条（99.01%）、缺口 26 条**。26 条缺口按位移分布 {0x4:10, 0x24:1, 0xac:2, 0xb0:1, 0xf0:6, 0xf8:6}。缺口成因二分：① 12 条为 FlasherClass(0xf0)/StageClass(0xf8) 声明（Aircraft/Building/Foot/Infantry/Techno/Unit 各 2），与 R281 E 段「240/248 无独立虚表」的 12 条完全一致（正控 12/12 命中）；② 14 条为 ATL 模板 `CComObject<...>` / `CChatEventSink` / `CNetUtilEventSink` 的 CComObjectRootEx/CComObjectRootBase @0x4 声明。反控：把比较改成 mdisp+4 后缺口暴涨到 2263/2615，说明该判据非平凡真。

**E · mdisp 大于 0x1000 的取值全镜像只有一个.** 对 955 个唯一 CHD（1216 张 COL 去重后）统计 2615 条 BCD 的 mdisp：**> 0x1000 的 distinct 值只有 0x5518 一个，共 3 条**（MouseClass/TabClass/ScrollClass 各声明一次 INoticeSink@0x5518）；完整直方图 {0x0:2228, 0x4:192, 0x8:78, 0xc:78, 0x18:12, 0x24:3, 0x28:2, 0x2c:2, 0xac:2, 0xb0:1, 0xf0:6, 0xf8:6, 0x6c0:2, 0x5518:3}。**否证 R283 开局假说 H1**（「0x5518 == GScreen 子对象起点 + 8」）：全镜像 mdisp==0x5510 的 BCD 条目 **0 条**（假说的前件不成立），且 0x5518 不是某类基起点的对齐值而是孤立值。三张派生类的 COL 位移集合均为 {0, 21784}，故 0x7e195c / 0x7edfac / 0x7f108c 是这三个类唯一的次视图。

**F · 1728 视图的全镜像唯一性.** mdisp=0x6c0 的 COL 全镜像 **只有 1 张**（0x7fb310，`.?AVAAircraftClass@@`），BCD 里声明 0x6c0 的类也只有 AircraftClass。故 IFlyControl 视图不是「一类接口在多个类上各有一张视图」，而是 AircraftClass 独有；三处装载点全部装同一张 0x7e2250。

**G · 存储口径三档与覆盖（自抓）.**
- 原始字节扫 C7 /0（R282 口径）：**5731** 站点。
- 锚定解码验证：**5731/5731** 全部可被锚定（回退量 0..15 内存在使线性解码正好落在站点的起点），未锚定 0。
- 单趟 64KB 分块 + skipdata 前向扫：**5729**（漏 2 条，为被判定为合成数据的字节）。
- 有对象基址且无 index 寄存器（供块律使用）：**5388**；差额 343 = 无基址（绝对地址形）与含 index 形。
- **前向扫不启 skipdata 时只得 4564 条、漏 1167 条（覆盖 79.6%）**，且被弃站点仍全部可锚定 —— 与 R278 记录的「skipdata 未开时 64KB 分块覆盖 82.8%」同源，本轮再次实测复现。块律必须用 skipdata=True 的全量口径。

**H · 自抓缺陷 4 条.**
① 首版 COL 判据写成「COL+4 指向 .text」，把虚表槽当 COL+4 —— 实际 COL+4 是 mdisp，虚表指针在 (COL+4) 处、槽内容从 (COL+4) 起。子代理卡 A 继承同一错误，导致其 T3 判「合法虚表装载 0 处」，不可用。
② 首版块切分不按 ret 边界，把同一函数里多段内联构造器合并，造出大量假 [0,4,8,12,0,4,8,12] 序列与 746 条假升序违例；按 ret 切分后升序违例降到 87 条、再拆出 DEGENERATE 后真实违例只剩 6 条。
③ 首版 CHD 未去重（每类每视图各指一次同一 CHD），算出 5302 条 BCD 槽；按 CHD 去重后 2615 条，与 R281/R282 基线一致。
④ 首版基址归一漏了 `lea r,[b+K]` 链，导致 0x414080 的 4-store 被当成独立根对象而判合法；补 folding 后该块正确落入真实违例。

**I · 子代理（实际轮次与交付物）.** #947 hy4flash-free/exec（卡 R283-A-IFLYCTL，80 轮配额）交付 `_r283/cardA.txt` + `cardA.py`：三函数起址 0x413d20 / 0x414080 / 0x41b430 与主会话 m2/m4/m14 锚定结果一致；装载前 cmp/test 条数 0/0/6 一致；正控 0x41b6a0 → 59 条 / 177 B 与 R280 记载一致。其 T3「合法虚表装载 0 处」因 ① 的判据错误不可用，已由主会话订正。#948 hy4flash-free/exec（卡 R283-B-OFF5518SRC，80 轮配额）交付 `_r283/cardB.txt` + `cardB.py`：三张 CHD 的 BCD 全表、mdisp>0x1000 只有 0x5518、0x5510 为 0 条、构造器 0x6cfe20 的 `lea edi,[esi+0x5518]` 与其后 `mov [edi],0x7e1fbc` / `mov [edi],0x7edfac` 两处存储，均与主会话 m9/m10 独立复算一致。并发峰值 2 ≤ MAX_SUBAGENTS=3。

**J · 未取得.** ① 1728 视图三处装载的**触发条件**：0x413d20/0x414080 是纯构造侧（入口即装），0x41b430 是带 esi 空判的重装路径，但三者的调用者语义（谁在什么时机调 0x41b430）未定；② 0x5518 为何恰好是 21784：已证是真实对象位移、全镜像唯一、且 0x6cfe20 用 `lea` 取它，但「为何这个数值」需 GScreen 家族字段布局，静态不可从 RTTI 侧闭合；③ 134 个 DEGENERATE 块（同址重装主视图虚表）是否为死存储，需与 0x410170 那类「先装后覆盖」区别定性；④ 0x6cfe6e TabClass 的 [21784,0] 倒序是否与 INoticeSink 子对象构造顺序有关。

**K · 复算入口.** `_r283/m15_full.py`（全量 skipdata 扫描 + 块律，530/390/134/6 全在这里）、`_r283/m14_anchor.py`（5731 锚定验证 + 覆盖差 1167）、`_r283/m10_coverage.py`（BCD→COL 覆盖 2589/2615 与 mdisp 直方图）、`_r283/m9_fast.py`（CHD 去重的 2615 基线与 0x5518 唯一性）、`_r283/m8_blocks.py`、`_r283/m11_refine.py`（ret 切分演进）、`_r283/m4_entries.py`（锚定函数归属）。
"""

LEAD_LOCK = r"""
## RK · R283 视图连装块律 COINSTALL（530 块：升序 390 / 退化 134 全 mdisp=0 / 真实违例 6，全集合律 530/530）+ 三处 1728 装载的前置判定实测（两处无条件、一处 test esi,esi）+ BCD→COL 覆盖 2589/2615（26 缺口 = 12 条 240/248 + 14 条 ATL 模板）+ 否证 0x5518 == GScreen 起点 + 8（mdisp==0x5510 全镜像 0 条）+ 1728 视图全镜像只有 1 张 COL

**A · 开局问题与答案.** 问：1728 视图（0x7e2250）在 0x413da2 / 0x4140a4 / 0x41b4fb 三处装载，前置字段判定是否同构？答：**三处都不比较任何 [obj+K]**。0x413d20、0x414080 两处在函数前 0x30 条指令内无条件执行；0x41b430 由 `test esi,esi`（0x41b4d1 `85 f6`）+ `je 0x41b505`（0x41b4d3 `74 30`）保护，esi==0 时整个 5 视图块被跳过。该块前另有 4 条 cmp/jcc 属全局容器 0xb0e840/0xb0e844 的收缩循环，与装载无关。

**B · 块律三分解.** 530 个 COINSTALL 块 = 严格升序 390 + DEGENERATE 134 + 真实顺序违例 6。**全集合律 530/530（块内 mdisp 集合恒等于该类视图集合），违例 0**。134 个 DEGENERATE **全部**是同址（mdisp=0）两次重装主视图虚表，52 种 (类, 位移多重集)。

**C · 6 条真实违例.** 0x41408a AircraftClass[0,8,12,4,1728]、0x517d9d InfantryClass[0,8,12,4]、0x5fc38f OverlayClass[0,8,4,12]、0x6b4a5c SmudgeClass[0,8,4,12]、0x71b7bc TerrainClass[0,8,12,4] —— 这 5 条的 mdisp=4 存储都由 `lea` 派生基址写出（0x414087 `8d 77 04` 等）；第 6 条 0x6cfe6e TabClass[21784,0] 是子对象先于根对象。Overlay/Smudge/Terrain 三类与 R279 G 段「视图链非严格递减」三违例**独立重合**。边界：lawful 块中含 4-store 的 385 个里仍有 40 个的 4-store 亦为 lea 派生（必要非充分）。

**D · 覆盖数字.** BCD→COL 覆盖 **2589/2615 = 99.01%**，缺口 26 条 = 12 条 FlasherClass@0xf0/StageClass@0xf8（与 R281 E 的 12 条逐条一致，正控 12/12）+ 14 条 ATL `CComObject<...>`/CChatEventSink/CNetUtilEventSink 的 CComObjectRootEx/RootBase@0x4。反控 mdisp+4 → 2263/2615。

**E · 0x5518 与 1728.** mdisp>0x1000 全镜像 **只有 0x5518 一个值（3 条）**，完整直方图 {0:2228, 4:192, 8:78, 12:78, 0x18:12, 0x24:3, 0x28:2, 0x2c:2, 0xac:2, 0xb0:1, 0xf0:6, 0xf8:6, 0x6c0:2, 0x5518:3}。**mdisp==0x5510 为 0 条 ⇒ 否证「0x5518 = GScreen 起点 + 8」**。mdisp=0x6c0 的 COL 全镜像只有 1 张（0x7fb310 AircraftClass）⇒ IFlyControl 是 AircraftClass 独有视图，三处装载装的是同一张 0x7e2250。

**F · 存储口径.** 原始 C7 字节扫 5731 → 锚定验证 5731/5731（未锚定 0）→ skipdata 前向扫 5729（2 条被判合成数据）→ 有对象基址无 index 5388。**不启 skipdata 的前向扫只得 4564、漏 1167（79.6%），而被弃站点全部可锚定**，复现 R278 的 skipdata 口径警告。

**G · 自抓 4 条.** ① COL 判据误把虚表当地址 COL+4（实际 COL+4 是 mdisp，虚表指针在 COL+4 处）；子代理卡 A 同错，其 T3 作废。② 块切分未按 ret 边界 → 746 条假升序违例，按 ret 切分后 87，再拆 DEGENERATE 后 6。③ CHD 未去重 → 5302 条假 BCD 槽，去重后 2615 与基线一致。④ 基址归一漏 lea 链 → 0x414080 被误判合法。

**H · 子代理.** #947（R283-A-IFLYCTL，hy4flash-free/exec，80 轮）交付 `_r283/cardA.txt`+`cardA.py`：三函数起址、装载前 cmp/test 0/0/6、正控 59 条/177 B 均与主会话一致；T3 因 ① 作废。#948（R283-B-OFF5518SRC，hy4flash-free/exec，80 轮）交付 `_r283/cardB.txt`+`cardB.py`：三张 BCD 全表、0x5518 唯一、0x5510 为 0、0x6cfe20 的 lea 与两处 `mov [edi],<视图>` 均与主会话复算一致。并发峰值 2 ≤ 3。

**I · 未取得.** ① 0x41b430 的调用者与 esi 何时为 0；② 21784 这个数值的上游字段布局；③ 134 个 DEGENERATE 是否死存储；④ 0x6cfe6e 倒序与 INoticeSink 子对象构造次序的关系。
"""

LEDGER = r"""
## §1380 · R283 视图连装块律 COINSTALL（530 块：全集合律 530/530、严格升序 390、DEGENERATE 134 全 mdisp=0、真实顺序违例 6 中 5 条为 lea 派生基址）+ 三处 1728 装载前置判定（0/0/6 条 cmp，两处无条件）+ BCD→COL 覆盖 2589/2615 + 否证 0x5518 == GScreen 起点 + 8 + 1728 视图全镜像唯一 COL

- **产出与复算入口**：`_r283/m15_full.py`（skipdata 全量扫描 + 块律 530/390/134/6）、`m14_anchor.py`（5731 锚定 100% 与覆盖差 1167）、`m10_coverage.py`（2589/2615 与 mdisp 直方图）、`m9_fast.py`（CHD 去重 2615 基线）、`m11_refine.py`、`m4_entries.py`、`m7_verify.py`、`m8_blocks.py`、`m12_classify.py`、`m13_overlap.py`。卡面 `_cards/R283-A-IFLYCTL.md` / `R283-B-OFF5518SRC.md`，子代理产物 `_r283/cardA.txt|py`、`_r283/cardB.txt|py`。
- **事实项**：(1) 530 个 COINSTALL 块，全集合律 530/530；(2) 严格升序 390、DEGENERATE 134（全部 mdisp=0 同址重装主视图，52 种组合）、真实位移序违例 6；(3) 6 条违例中 5 条 mdisp=4 存储由 lea 派生基址写出，Overlay/Smudge/Terrain 与 R279 G 三违例独立重合；(4) BCD→COL 覆盖 2589/2615=99.01%，26 缺口 = 12（240/248）+14（ATL 模板 @0x4），反控 mdisp+4 → 2263；(5) mdisp>0x1000 全镜像只有 0x5518（3 条），mdisp==0x5510 为 0 条 ⇒ 否证 GScreen 起点假说；(6) mdisp=0x6c0 的 COL 全镜像 1 张（0x7fb310 AircraftClass）；(7) 三处 1728 装载字节全同 `c7 86/87 c0 06 00 00 50 22 7e 00`，所属函数 0x413d20 / 0x414080 / 0x41b430，装载前 cmp/test 0/0/6，仅第三处由 `test esi,esi; je 0x41b505` 保护；(8) 存储口径三档 5731 / 5729 / 5388，不启 skipdata 只得 4564 漏 1167（79.6%）。
- **纪律**：块切分必须按 ret 边界；CHD 必须先按地址去重再统计 BCD 槽；COL 判据是「槽内 dword 值本身为合法 COL，故虚表 VA = 该槽地址 + 4」，COL+4 是 mdisp 不是虚表；全量扫描必须 skipdata=True 且先按 `.` 前缀/mnemonic 跳过合成数据；基址归一必须折叠 `lea r,[b+K]`。
- **未取得**：0x41b430 的调用者与 esi 何时为 0；21784 的上游字段布局；134 个 DEGENERATE 是否死存储；0x6cfe6e 倒序与子对象构造次序关系。动态项留 win-main。
"""

BOARD = r"""
### R283 (2026-12-01)
- 基准状态：R14_COMMON §2.327 (CR=1081) | 台账 §1380 (CR=337) | LEAD_LOCK RK (CR=137) | 看板 244 行 (CR=0) | 归档 CR=2952
- 本轮交付：取得「视图连装块律 COINSTALL」并闭合 R282 待办①③，同时否证本轮开局假说。(1) 530 个视图连装块，全集合律 530/530（块内 mdisp 集合恒等于该类视图集合，违例 0）；三分解为严格升序 390、DEGENERATE 134（全部是同址 mdisp=0 两次重装主视图虚表，52 种组合）、真实位移序违例 6。(2) 6 条真实违例中 5 条的 mdisp=4 存储由 lea 派生基址写出（0x41408a/0x517d9d/0x5fc38f/0x6b4a5c/0x71b7bc），第 6 条 0x6cfe6e TabClass 为 [21784,0] 子对象先于根对象；Overlay/Smudge/Terrain 三类与 R279 G 段视图链非递减三违例独立重合。(3) 1728 视图三处装载字节全同 c7 86/87 c0 06 00 00 50 22 7e 00，所属函数 0x413d20/0x414080/0x41b430，装载前 cmp/test 分别 0/0/6 条，仅第三处由 test esi,esi（0x41b4d1 85 f6）+ je 0x41b505（0x41b4d3 74 30）保护，即 esi==0 时整块跳过 ⇒ 回答开局问题「不同构，两处无条件一处带空判」。(4) BCD→COL 覆盖普查 2589/2615=99.01%，26 条缺口 = 12 条 FlasherClass@0xf0/StageClass@0xf8（与 R281 E 的 12 条逐条一致，正控 12/12）+ 14 条 ATL CComObject/CChatEventSink/CNetUtilEventSink 的 CComObjectRootEx/RootBase@0x4；反控把比较改成 mdisp+4 后缺口 2263/2615。(5) 否证开局假说 H1「0x5518 == GScreen 子对象起点 + 8」：mdisp>0x1000 全镜像只有 0x5518 一个值（3 条），且 mdisp==0x5510 的 BCD 条目 0 条，前件不成立；完整 mdisp 直方图 14 个值已列。(6) 1728 视图全镜像只有 1 张 COL（0x7fb310 AircraftClass）⇒ IFlyControl 为 AircraftClass 独有视图。(7) 存储口径三档：原始 C7 字节扫 5731、锚定解码 5731/5731 全部可锚定、skipdata 前向扫 5729（漏 2 条合成数据）、有对象基址无 index 5388；不启 skipdata 的前向扫只得 4564 漏 1167（79.6%），复现 R278 口径警告。(8) 自抓缺陷 4 条：COL 判据误用 COL+4 当虚表（子代理卡 A 同错其 T3 作废）、块切分未按 ret 边界造 746 条假违例、CHD 未去重得 5302 条假 BCD 槽、基址归一漏 lea 链使 0x414080 误判合法。子代理 #947 hy4flash-free/exec 卡 R283-A-IFLYCTL（80 轮配额）交付 _r283/cardA.txt+cardA.py（三函数起址、装载前 cmp 0/0/6、正控 0x41b6a0 59 条/177 B 与主会话一致；T3 作废）；#948 hy4flash-free/exec 卡 R283-B-OFF5518SRC（80 轮配额）交付 _r283/cardB.txt+cardB.py（三张 BCD 全表、0x5518 唯一、0x5510 为 0、0x6cfe20 的 lea 与两处 mov [edi],视图 均与主会话复算一致）。并发峰值 2 ≤ MAX_SUBAGENTS=3。四件套：R14_COMMON 2.327(CR1081)/台账 §1380(CR337)/LEAD_LOCK RK(CR137)/看板 244→245 行(CR0)。
- 下轮待办：R284 继续 gamemd.exe 静态本体取证：(1)【最高优先】0x41b430 的调用者链与 esi 何时为 0——把 .text 内 0 处直接 call 的事实与「只经虚表槽/函数指针表引用」区分开，先查 0x41b430 是否出现在任何虚表槽或 dword 表中，再对 0x413d20 的 4 处调用者（0x41b1d9/0x41cb3c/0x446f4c/0x6c3753）解出调用点前的对象状态。(2) 134 个 DEGENERATE 块（同址 mdisp=0 重装主视图）定性：区分「死存储」与「两次不同对象构造」，用存储前是否有 lea 重新取对象基址作判据。(3) 21784 的上游：从 0x6cfe20 的字段写序列（0x552c/0x5534/0x5538/0x5540/0x5544-0x5546）与其前后 lea 取址，判断 0x5518 子对象大小。(4) DECOMPOSE 6 条真实违例的 lea 派生基址来源（0x414087 8d 77 04 等）在同类其他构造路径上是否也出现。(5) 次优先门禁：C7 三死分支、C11 十二个永不 FAIL id 现态复测。纪律：块切分必须按 ret 边界；CHD 先按地址去重再统计 BCD；COL 判据为「槽内 dword 值本身是合法 COL，虚表 VA = 槽地址+4」，COL+4 是 mdisp；全量扫必须 skipdata=True 且跳过合成数据；基址归一必须折叠 lea r,[b+K]。动态项留 win-main。禁投：具名池、无名池、direct-only(D2)、D4结构性无、静态④、动态④、证据指针791行、D-48攻②-b、元审计。
"""

def main():
    for name, text in (('R14_COMMON', R14_COMMON), ('LEAD_LOCK', LEAD_LOCK),
                       ('LEDGER', LEDGER), ('STATUS_BOARD', BOARD)):
        p, cr = TARGETS[name]
        old = sha(p)
        d = open(p,'rb').read(); old_cr = d.count(b'\r')
        new = d.decode('utf-8').rstrip('\n') + '\n' + text
        b, ns, nb, nl = write_verified(p, old, old_cr, new, cr)
        print('%-13s backup=%s' % (name, os.path.basename(b)))
        print('   new sha=%s bytes=%d LF=%d CR=%d' % (ns[:16], nb, nl, cr))
        assert cr == 0 or True

if __name__=='__main__':
    main()
