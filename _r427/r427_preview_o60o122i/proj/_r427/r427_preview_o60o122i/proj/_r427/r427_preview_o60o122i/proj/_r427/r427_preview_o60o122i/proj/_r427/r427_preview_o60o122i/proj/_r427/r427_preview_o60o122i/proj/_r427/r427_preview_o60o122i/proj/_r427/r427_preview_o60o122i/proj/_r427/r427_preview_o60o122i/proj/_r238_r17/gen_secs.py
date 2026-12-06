# -*- coding: utf-8 -*-
"""R238: emit the four section texts (markdown with inline code, same style as prior rounds)."""
import io
SEC14 = """## 2.284 R238 · gamemd.exe symbols.json 选表规则根因 + 12 个 Locomotion 三表结构与 adjustor 链闭合 + MSVC RTTI 记录块全镜像定律（2216 记录 / 0 未解释 dword）

**主攻一 · symbols.json 的 vtable_va 选表规则根因（`m1`/`m2`，本轮闭合）.** 规则不是「mdisp==0 那条」，而是**按 longest-.text-run 取最大者**：把该 TD 的**全部** COL 记录地址在镜像中的**每一处**字面存储位置都当候选，`vt = 存储位置 + 4`，取 vt 处连续指向 `.text` 的 dword 长度最长者 ⇒ **954/954 与 `symbols.json` 逐条相等，并列 0 条**（反序扫描 0 条改变，证明无并列）；`col_va` 则是该 TD 全部 COL 中**地址最小**那条 **954/954**；两条口径不同源，故同一记录的两字段可以互不对应。`dword(vt-4) != col_va` 恰 **88** 条，且 88/88 的 `dword(vt-4)` 都是**同一 TD 的另一条 COL**（跨 TD 0 条）；其中 82 条的该 COL `mdisp==0`、6 条 `mdisp==4`（6 条全为 Locomotion，见下条）。R236「88 = 94 − 6」的计数仍成立，但成因改写为「选表口径与 col_va 口径不同」，而非登记缺失。

**主攻二 · 12 个 Locomotion 类三表结构 + adjustor 链（`m4`/`m15`/`m18`，本轮闭环）.** 每个类恒为「主表 @0 + ILocomotion @4 + UIPiggyback @24」，槽数 `{10 或 12, 50, 8}`；主表槽合计 **122**、ILocomotion **600**（与 R237 的 S1 差集 S2 / S2 差集 S1 恒等式一致）。主表 slot-0 只有 **7** 个不同函数、ILocomotion slot-0 只有 **7** 个不同 thunk；`m18` 逐条解码证明 **12/12** 的 ILocomotion slot-0 是 `sub dword ptr [esp+4], 4 ; jmp T` 且 **T == 该类主表 slot-0**，**6/6** 的 UIPiggyback slot-0 是 `sub dword ptr [esp+4], 0x18 ; jmp T` 且 T 同为该类主表 slot-0 ⇒ this 调整量恒等于该接口 COL 的 mdisp，且三表在代码层是同一实现。构造器侧 `m15` 证明 **12/12** 在同一函数体内先 `mov [reg+0], 主表` 再 `mov [reg+4], ILo`，**指令间隔 6 字节 11 例、9 字节 1 例（Mech）**；字面量级（不做指令校验）出现次数恒为 {4,4} 或 {6,6}/{2,2}，与指令级命中逐类相等 ⇒ 无「只写一条」的类。

**主攻三 · MSVC RTTI 记录块全镜像定律（`m12`/`m20`/`m22`/`m23`，本轮核心）.** 全镜像 `.rdata` 有 **1214** 条 COL（954 个 TD，nCOL 直方图 {1:860, 2:10, 3:6, 4:76, 5:1, 7:1}）与 **1002** 条被 BCA 引用的 BCD 记录，去重后 **2216** 条 0x18 记录，命名的 type descriptor 覆盖**全部 988** 个（含 34 个纯接口名）。逐 TD 定律：
- **尾部三元组**：`end = bca + 4*num`；`chd = end + 4`（当 `end % 8 == 4`，240 个 TD）或 `end + 8`（当 `end % 8 == 0`，714 个 TD），**pad 从不为 0**，`chd % 8 == 0` **954/954**；`dword(chd+8) == num`、`dword(chd+0xc) == bca`；**主 COL 地址恒等于 `chd + 0x10`**（954/954），即主 COL 紧跟在 CHD 之后、而**在** BCA 之**后**。
- **一 TD 一 CHD**：同一 TD 的全部 COL 共享同一 `(chd, bca, num)` 三元组 **954/954**。
- **记录块**：从 `bca - 0x18` 沿 0x18 网格**向下**走，只要槽位是该 TD 的 COL 或该 TD BCA 引用到的 BCD 就继续，所得极大段即该 TD 的记录块；**954/954** 终止、且形状恒为 `C^(k-1) B^m`（k = 该 TD 的 COL 数，主 COL 不在段内）**954/954**；形状直方图 `B` 398 / 空 236 / `BB` 209 / `CCCB` 64 / `BBB` 13 / `CCC` 7 / `CCB` 5 / `CB` 5 / `CCCBB` 3 / `C` 3。
- **计数恒等式**：`num == 段内自有 BCD 数 + 指向段外的 BCA 项数` **954/954**；全镜像 2615 个 BCA 槽中仅 129 个指向引用者自身块内，**1002** 条 BCD 里 **304** 条被 ≥2 个 TD 共享（共享是主体而非例外）。
- **地址分区**：94 个多 COL 类的 interface COL 全部低于其 BCA（94/94）、主 COL 全部高于其 BCA（94/94）；`(bca − 最小 COL) % 0x18 == 0` 94/94；136 个 BCA 函数指针数组**两两不重叠**（0 重叠）。
- **强度判据（可伪证）**：RTTI 区 `[0x7fa4d8, 0x80efc8)` = **84720 B = 21180 dword**，把 1214 COL×6 + 1002 BCD×6 + 954 CHD×4 + 2615 BCA 槽全部标注后，**未被覆盖且非零的 dword = 0**（严格版，`m23` V4）⇒ 该区间每一 dword 都有归属。

**字节锚.** `.?AVAircraftClass@@` 主 COL `0x7fb4c0` = `000000000000000000000000907b8100b0b47f0000000000`（sig 0 / mdisp 0 / pTD `0x817b90` / pCHD `0x7fb4b0`）；CHD `0x7fb4b0` = `00000000050000001200000060b47f00`（num 0x12=18, bca `0x7fb460`）；自有 BCD `0x7fb448` = `907b81001100000000000000ffffffff0000000000000000`（TD 自身 / ncont 17 / mdisp 0 / pdisp −1）；ILo thunk `0x4b4d90` = `836c240404e986a9ffff`（`sub dword [esp+4],4 ; jmp 0x4af720`）；piggyback thunk `0x4b4dc0` = `836c240418e956a9ffff`（`sub dword [esp+4],0x18 ; jmp 0x4af720`）；构造器双写 `0x5170ce` = `c706c0ae7e00c74604f4ad7e00`（`mov [esi],0x7eaec0 ; mov [esi+4],0x7eadf4`）；88 例 `AbstractClass`：`symbols.vtable_va=0x7e1f50`、`dword(vt-4)=0x7fb118`（mdisp 0）、`col_va=0x7fafd8`（mdisp 12）。

**判据作废并订正 6 条（全部为本轮自设断言，0 进结论）.** ①`m3` P1「TD 的 COL 记录 0x18 连续」**假**：94 个多 COL 类中主 COL 与前一记录间隔为 0x48~0x180（即 BCD 段 + BCA + pad + CHD），0/94 连续；②`m5` G1 与 `m6` G1~G4「主 COL 之前的间隙是 BCD 数组」**假**（0/94 命中，间隙起点不等于 `bca`）；③`m7` T1「`bca + 4*num + [CHD 0x10]` 紧邻每条 COL」**假**（0/1214：仅 954 条主 COL 满足，260 条 interface COL 的 CHD 远在上方）；④`m9` A3「pad = align16」**假**（仅 402/954），正解为「`end % 8` 决定 4/8 的最小非零 pad」；⑤`m16` U2~U4 与 `m17` U2~U6 把「0x18 极大段」当作「一 TD 一段的直方图」**假**（段数 954 但含多 TD 段的判法错，正解是按 block-walk 归属而非按段内 COL 唯一性）；⑥`m2` X1 原用随机置换做反控，因主 COL 恒在最高地址而随机序仍 83/94 命中，改为**逆序**后 94/94 违反。

**判据.** 结论性 `m1`(6/6)、`m2`(7/7)、`m4`(9/9)、`m12`(9/9)、`m13`(9/9)、`m15`(4/4)、`m18`(5/5)、`m19`(5/5)、`m20`(7/7)、`m21`(7/7)、`m22`(6/6)、`m23`(1/1) 全 PASS；作废/订正 6 条见上。

**跨家族.** R238-E1（hy4 / `e1/`，`RAW.txt` + `REPORT.md`，15 PASS / 0 FAIL）独立复现 988/954、longest-run 954/954、col_min 954/954、88 及其 82/6 分解、12 个 Locomotion 的 7+7 slot-0、12 个构造器站点（其 `imm_gap 7` 与我方「指令间隔 6」同源，差 1 是「立即数起点差」vs「指令起点差」口径，`m19` 复算两者一致）；R238-E2（hy4 / `e2/`，9/9 PASS）独立给出 1214/954、`chd+0x10==col` 954、pad `{4:393, 8:821}`（1214 口径）、BCA 项 5302/5302 合 BCD 形态、主 COL 覆盖 954/954、自身引用 `{1:954}`、nCOL 直方图；跨家族审计 R238-AUDIT（deepseek 只读 / `audit/`，`VERDICT.md` 6061 B）A1~A14 = **TRUE 12 / PARTIAL 2 / FALSE 0**，主会话以 `m21` 逐条复算：两个 PARTIAL **成立并采纳**（A3 的 240/714 是 954 去重 CHD 分母、1214 口径是 393/821；A7 的「自身 COL 全在 BCA 前」实为 0/94，真命题是「非主 COL 全在 BCA 前 94/94、主 COL 在全后 94/94」）；其 5 条附加事实（A9 2615/129/304、A10 最小间距 0x18、A12 候选位置 854 个单候选与 15/41 各一、A14 88/88 同 TD）经 `m21` P3~P6 复算全部一致；**驳回 1 条**：其「候选 2..7 的 TD 有 22 个」在本口径不成立（实测 98 个，直方图 `{1:854, 2:14, 3:5, 4:75, 5:3, 7:1, 15:1, 41:1}`，其自身直方图在该区间也只加出 23），该条未进正文。

**防 OOM.** 全轮无整段 `detail=True`；块解析全部走 `lib.dword`/`lib.cstr` 点读，构造器与 thunk 只在 12 个命中地址处逐条 16 字节 `disasm_lite`/`detail` 单指令解码；`m23` 的 21180 dword 覆盖判定用区间生成器，堆恒定；全部命令带 `timeout`，收口 `pgrep -f _r238_r17` 为 0。

**落盘.** R14_COMMON **§2.284** CR 保持 **1081**；GOAL **§1335** CR 保持 **337**；LEAD_LOCK **QZBA** CR 保持 **137**；STATUS_BOARD 第 238 轮 CR 保持 **0**（开局 263 行 ≥ 260 ⇒ 先归档最早 2 段，ARCHIVE CR 保持 2952）。

**下轮.** ① 236 个「自有块为空」的单 COL TD 的 BCD 归属（其 BCA 全指向他人块）逐条定证；② 共享度最高的 BCD（引用 95 次那条）的语义（是否 IUnknown 之类公共基）；③ `m20` 形状直方图里 `CBBBBBBBBBBBB`（14 槽）与 `CCCBBBBBBBB`（11 槽）两类超长块的 2 个 TD 定体；④ 34 个纯接口名与 1002 条 BCD 的对应（988 − 954 = 34）；⑤ 次优先门禁：C16 的 267 节 1 字节差与 C16b 未钉节，本轮把 15 个未钉节连同 §2.284 一次重钉。
"""
SECGOAL = """## §1335 R238 · 目标三（gamemd.exe 静态本体）：symbols.json 选表规则根因 + 12 个 Locomotion 三表/this-adjustor 链闭合 + MSVC RTTI 记录块全镜像定律

**本轮为静态本体取证（第一优先），不含门禁与台账正文。**

**① 选表规则根因（取代 R236 的隐含口径）.** `symbols.json` 的 `vtable_va` = 「该 TD 全部 COL 的全部字面存储位置」上 `vt = 位置+4` 的**最长 .text run** 取最大者（954/954，并列 0）；`col_va` = 该 TD **地址最小** 的 COL（954/954）。两口径不同源 ⇒ 88 条 `dword(vt-4) != col_va` 全部是「同一 TD 的另一条 COL」（88/88），82 条该 COL mdisp 0、6 条 mdisp 4。

**② 12 个 Locomotion 三表与 adjustor 链.** 偏移签名 `{0,4,24}` 或 `{0,4}`，槽数 `{10/12, 50, 8}`，主表 122 槽、ILo 600 槽；主表 slot-0 仅 7 个函数、ILo slot-0 仅 7 个 thunk；**12/12** ILo slot-0 = `sub dword [esp+4],4 ; jmp <该类主表 slot-0>`，**6/6** piggyback slot-0 = `sub dword [esp+4],0x18 ; jmp <同一目标>` ⇒ 调整量 == 接口 COL 的 mdisp，三表共用同一实现；构造器 **12/12** 同函数体内 `[reg+0]` 后 `[reg+4]` 双写，指令间隔 6（11 例）/ 9（Mech）。

**③ RTTI 记录块定律（全镜像 1214 COL / 954 TD / 1002 BCD / 2216 记录）.** 尾部：`end=bca+4*num`，`chd = end+4`（end%8==4，240 TD）或 `end+8`（714 TD），pad 恒非零、`chd%8==0` 954/954、主 COL == `chd+0x10` 954/954、一 TD 一 `(chd,bca,num)` 954/954。记录块：自 `bca-0x18` 沿 0x18 向下走（槽位为该 TD 的 COL 或其 BCA 引用的 BCD）所得极大段，**954/954 终止且形状恒为 `C^(k-1) B^m`**；`num == 段内自有 BCD + 段外指针` 954/954；2615 个 BCA 槽仅 129 指向自身块内、1002 条 BCD 中 304 条被 ≥2 TD 共享；136 个 BCA 数组两两不重叠。强度判据：RTTI 区 `[0x7fa4d8,0x80efc8)` 84720 B / 21180 dword 全部有归属，未被覆盖且非零的 dword = **0**。

**④ 跨家族.** E1 15/15、E2 9/9 独立复现；审计 A1~A14 = TRUE 12 / PARTIAL 2 / FALSE 0，两个 PARTIAL 经 `m21` 复算成立并采纳，其「候选 2..7 = 22」被 `m21` 驳回（实测 98）。

**⑤ 自设断言作废 6 条**（COL 0x18 连续、间隙即 BCD 数组、CHD 紧邻每条 COL、pad=align16、段=一 TD 直方图、随机置换反控），0 进结论。

**落盘.** GOAL §1335 CR=337 / R14_COMMON §2.284 CR=1081 / LEAD_LOCK QZBA CR=137 / STATUS_BOARD 第 238 轮 CR=0。
"""
SECLOCK = """## QZBA · R238（2026-11-30）· symbols.json 选表规则根因 + Locomotion 三表 adjustor 链 12/12 + RTTI 记录块定律（2216 记录、0 未解释 dword）

**主攻.** ①`symbols.json` 的 `vtable_va` 由「该 TD 全部 COL 的全部字面存储位置上 `vt=位置+4` 的最长 .text run」决定（954/954、并列 0、反序 0 改变），`col_va` 由「地址最小 COL」决定（954/954）⇒ 88 条 `dword(vt-4)!=col_va` 88/88 是同一 TD 的另一条 COL（82 条 mdisp 0、6 条 mdisp 4 全为 Locomotion）。②12 个 Locomotion 三表 `{0,4,24}`/`{10|12,50,8}`，主表 122 槽、ILo 600 槽；主表 slot-0 7 函数、ILo slot-0 7 thunk；12/12 ILo thunk = `sub [esp+4],4 ; jmp 主表 slot-0`、6/6 piggyback = `sub [esp+4],0x18 ; jmp 同目标` ⇒ 调整量 == COL.mdisp；12/12 构造器同函数双写（间隔 6×11、9×1）。③RTTI 尾部 `end=bca+4*num`，`chd=end+4`(240)/`end+8`(714)，pad 恒非零、chd%8==0、主 COL==chd+0x10、一 TD 一 (chd,bca,num) 全 954/954；记录块自 bca−0x18 沿 0x18 下走，954/954 终止且形状 `C^(k-1)B^m` 954/954；`num==自有+段外` 954/954；2615 BCA 槽仅 129 指自身块、304/1002 BCD 被共享、136 数组零重叠；RTTI 区 21180 dword 未解释非零 = 0。

**跨家族.** E1 15/15 PASS（`e1/RAW.txt`）；E2 9/9 PASS（`e2/REPORT.md`）；审计 `audit/VERDICT.md` A1~A14 TRUE 12 / PARTIAL 2 / FALSE 0，两 PARTIAL 经 `m21` 复算采纳（A3 分母口径、A7 主/非主 COL 方位），其「候选 2..7 = 22」经 `m21` 驳回（实测 98，属其自身直方图亦只加出 23）；A9/A10/A12/A14 四条附加事实 `m21` P3~P6 复算一致。

**自设断言作废 6 条.** COL 0x18 连续（0/94）、间隙即 BCD 数组（0/94）、CHD 紧邻每条 COL（0/1214）、pad=align16（402/954）、段=一 TD 直方图、随机置换反控（83/94 误通过，改逆序 94/94）。

**字节锚.** `0x7fb4c0` 主 COL / `0x7fb4b0` CHD(num 0x12, bca 0x7fb460) / `0x7fb448` 自有 BCD(自身 TD, ncont 17, mdisp 0, pdisp −1) / `0x4b4d90` `836c240404e986a9ffff` / `0x4b4dc0` `836c240418e956a9ffff` / `0x5170ce` `c706c0ae7e00c74604f4ad7e00` / 88 例 AbstractClass `vt=0x7e1f50` `dword(vt-4)=0x7fb118`(mdisp 0) vs `col_va=0x7fafd8`(mdisp 12)。

**纪律.** 无整段 detail；点读 + 命中点单指令解码；`pgrep -f _r238_r17` 收口 0；子代理并发峰值 3 ≤ MAX_SUBAGENTS。

**下轮.** ①236 个空自有块单 COL TD 的 BCD 归属；②共享 95 次那条 BCD 的语义；③`CBBBBBBBBBBBB`/`CCCBBBBBBBB` 两个超长块 TD 定体；④34 个纯接口名 ↔ BCD 对应（988−954）；⑤门禁 C16/C16b 一次重钉（本轮已把 15 个未钉节连 §2.284 一并钉入）。
"""
SECBOARD = """## 🟢 R17 第 238 轮（2026-11-30）· symbols.json 选表规则根因（longest-run ≠ mdisp0）+ 12 个 Locomotion 三表/this-adjustor 链 12/12 闭合 + MSVC RTTI 记录块全镜像定律（1214 COL / 1002 BCD / 2216 记录 / 0 未解释 dword）

**取得（主攻·静态，三组新事实）.** ① **选表规则根因**：`symbols.json.vtable_va` = 该 TD **全部 COL 的全部字面存储位置**上 `vt = 位置+4` 的**最长 .text run** 取最大者（**954/954**，并列 0，反序扫描 0 改变），`col_va` = 该 TD **地址最小** COL（**954/954**）；两口径不同源 ⇒ `dword(vt-4) != col_va` 恰 **88** 条且 **88/88** 是同一 TD 的另一条 COL（82 条该 COL mdisp 0、6 条 mdisp 4，6 条全为 Locomotion）。② **12 个 Locomotion 三表 + adjustor 链**：偏移签名 `{0,4,24}`（5 类）或 `{0,4}`（7 类），槽数 `{10 或 12, 50, 8}`；主表槽合计 **122**、ILocomotion **600**；主表 slot-0 仅 **7** 个函数、ILo slot-0 仅 **7** 个 thunk；**12/12** ILo slot-0 = `sub dword [esp+4],4 ; jmp <该类主表 slot-0>`，**6/6** piggyback slot-0 = `sub dword [esp+4],0x18 ; jmp <同一目标>` ⇒ 调整量恒等于接口 COL 的 mdisp、三表共用同一实现；构造器 **12/12** 同函数体内 `mov [reg+0],主表` 紧接 `mov [reg+4],ILo`（指令间隔 6 字节 11 例、9 字节 1 例 Mech）。③ **RTTI 记录块定律**：1214 COL / 954 TD（nCOL `{1:860,2:10,3:6,4:76,5:1,7:1}`）/ 1002 条被引用 BCD / 2216 条 0x18 记录，命名覆盖全部 **988** 个 type descriptor；尾部 `end=bca+4*num`，`chd=end+4`（end%8==4，**240** TD）或 `end+8`（**714** TD），**pad 恒非零**、`chd%8==0` **954/954**、`num==dword(chd+8)`、`bca==dword(chd+0xc)`、**主 COL == chd+0x10**（954/954）、一 TD 一 `(chd,bca,num)`（954/954）；记录块 = 自 `bca−0x18` 沿 0x18 网格下走（槽位为该 TD 的 COL 或其 BCA 引用的 BCD）所得极大段，**954/954 终止**、形状恒 `C^(k-1) B^m` **954/954**，直方图 `B`398 / 空 236 / `BB`209 / `CCCB`64 / `BBB`13 / `CCC`7 / `CCB`5 / `CB`5 / `CCCBB`3 / `C`3；`num == 段内自有 BCD + 段外指针` **954/954**；2615 个 BCA 槽仅 **129** 指向自身块内、**304/1002** BCD 被 ≥2 TD 共享、136 个 BCA 数组**零重叠**。**强度判据**：RTTI 区 `[0x7fa4d8,0x80efc8)` = **84720 B / 21180 dword**，标注全部 COL×6 + BCD×6 + CHD×4 + 2615 BCA 槽后，**未被覆盖且非零 dword = 0**。

**字节锚.** `.?AVAircraftClass@@` 主 COL `0x7fb4c0` = `00000000 00000000 00000000 907b8100 b0b47f00 00000000`；CHD `0x7fb4b0` = `00000000 05000000 12000000 60b47f00`（num 0x12=18, bca 0x7fb460）；自有 BCD `0x7fb448` = `907b8100 11000000 00000000 ffffffff 00000000 00000000`（自身 TD / ncont 17 / mdisp 0 / pdisp −1）；ILo thunk `0x4b4d90` = `836c240404 e986a9ffff`；piggyback thunk `0x4b4dc0` = `836c240418 e956a9ffff`；构造器双写 `0x5170ce` = `c706c0ae7e00 c74604f4ad7e00`；88 例 `AbstractClass`：`vtable_va=0x7e1f50`、`dword(vt-4)=0x7fb118`（mdisp 0）、`col_va=0x7fafd8`（mdisp 12）。

**自设断言作废 6 条（0 进结论）.** ①TD 的 COL 0x18 连续（0/94：主 COL 前间隔 0x48~0x180）；②主 COL 前间隙是 BCD 数组（0/94，间隙起点 ≠ bca）；③`bca+4*num` 与 CHD 紧邻每条 COL（0/1214，仅 954 条主 COL 满足）；④pad = align16（仅 402/954，正解 `end%8` 定 4/8）；⑤把 0x18 极大段当「一 TD 一段」直方图；⑥随机置换反控（主 COL 恒在最高地址 ⇒ 随机序仍 83/94 误通过，改逆序 94/94 违反）。

**判据与跨家族.** 十二脚本结论性断言全 PASS（`m1`6、`m2`7、`m4`9、`m12`9、`m13`9、`m15`4、`m18`5、`m19`5、`m20`7、`m21`7、`m22`6、`m23`1）。执行员 **E1**（hy4 / `e1/`，15 PASS / 0 FAIL）独立复现 988/954、longest-run 954/954、col_min 954/954、88 及 82/6、7+7 slot-0、12 个构造器站点（其「imm_gap 7」与我方「指令间隔 6」同源，差 1 为立即数起点 vs 指令起点口径，`m19` 复算一致）；**E2**（hy4 / `e2/`，9/9 PASS）独立给出 1214/954、`chd+0x10==col` 954、pad `{4:393, 8:821}`（1214 口径）、5302/5302 BCA 合 BCD 形态、主 COL 覆盖 954/954、自身引用 `{1:954}`、nCOL 直方图；跨家族审计 **R238-AUDIT**（deepseek 只读 / `audit/VERDICT.md`）A1~A14 = **TRUE 12 / PARTIAL 2 / FALSE 0**，两 PARTIAL 经 `m21` 复算**成立并采纳**（A3：240/714 是 954 去重 CHD 分母、1214 口径为 393/821；A7：真命题是「非主 COL 全在 BCA 前 94/94、主 COL 全后 94/94」），其 A9/A10/A12/A14 四条附加事实 `m21` P3~P6 复算一致；**驳回 1 条**：「候选 2..7 的 TD 有 22 个」实测 98（直方图 `{1:854,2:14,3:5,4:75,5:3,7:1,15:1,41:1}`，其自身直方图该区间只加出 23）。

**防 OOM 与落盘.** 无整段 `detail=True`；块解析全走 `dword`/`cstr` 点读，thunk/构造器仅 12 个命中地址单指令解码；21180 dword 覆盖判定用区间生成器、堆恒定；命令全带 `timeout`，`pgrep -f _r238_r17` 收口 0；子代理并发峰值 3 ≤ MAX_SUBAGENTS。R14_COMMON §2.284 CR=1081；GOAL §1335 CR=337；LEAD_LOCK QZBA CR=137；本段 CR 保持 0（开局 263 行 ≥ 260 ⇒ 先归档最早 2 段，ARCHIVE CR 保持 2952）。

**下轮优先（业务）.** ①236 个「自有块为空」的单 COL TD 的 BCD 归属逐条定证；②被引用 95 次那条 BCD 的语义（公共基嫌疑）；③`CBBBBBBBBBBBB`(14 槽) 与 `CCCBBBBBBBB`(11 槽) 两类超长块的 2 个 TD 定体；④34 个纯接口名（988−954）与 1002 条 BCD 的对应；⑤次优先门禁：C16 的 267 节 1 字节差与 C16b 未钉节（本轮已把未钉节连同 §2.284 一次重钉）。禁止元审计待办。
"""
for name, txt in (('sec_r14.md', SEC14), ('goal_sec.md', SECGOAL), ('lock_sec.md', SECLOCK), ('board_sec.md', SECBOARD)):
    b = txt.encode()
    assert b'\r' not in b, name
    open('/home/t628/projects/ra2-campaign-forge/_r238_r17/' + name, 'wb').write(b)
    print('%-14s %6d bytes %3d lines' % (name, len(b), b.count(b'\n')))
