## §1335 R238 · 目标三（gamemd.exe 静态本体）：symbols.json 选表规则根因 + 12 个 Locomotion 三表/this-adjustor 链闭合 + MSVC RTTI 记录块全镜像定律

**本轮为静态本体取证（第一优先），不含门禁与台账正文。**

**① 选表规则根因（取代 R236 的隐含口径）.** `symbols.json` 的 `vtable_va` = 「该 TD 全部 COL 的全部字面存储位置」上 `vt = 位置+4` 的**最长 .text run** 取最大者（954/954，并列 0）；`col_va` = 该 TD **地址最小** 的 COL（954/954）。两口径不同源 ⇒ 88 条 `dword(vt-4) != col_va` 全部是「同一 TD 的另一条 COL」（88/88），82 条该 COL mdisp 0、6 条 mdisp 4。

**② 12 个 Locomotion 三表与 adjustor 链.** 偏移签名 `{0,4,24}` 或 `{0,4}`，槽数 `{10/12, 50, 8}`，主表 122 槽、ILo 600 槽；主表 slot-0 仅 7 个函数、ILo slot-0 仅 7 个 thunk；**12/12** ILo slot-0 = `sub dword [esp+4],4 ; jmp <该类主表 slot-0>`，**6/6** piggyback slot-0 = `sub dword [esp+4],0x18 ; jmp <同一目标>` ⇒ 调整量 == 接口 COL 的 mdisp，三表共用同一实现；构造器 **12/12** 同函数体内 `[reg+0]` 后 `[reg+4]` 双写，指令间隔 6（11 例）/ 9（Mech）。

**③ RTTI 记录块定律（全镜像 1214 COL / 954 TD / 1002 BCD / 2216 记录）.** 尾部：`end=bca+4*num`，`chd = end+4`（end%8==4，240 TD）或 `end+8`（714 TD），pad 恒非零、`chd%8==0` 954/954、主 COL == `chd+0x10` 954/954、一 TD 一 `(chd,bca,num)` 954/954。记录块：自 `bca-0x18` 沿 0x18 向下走（槽位为该 TD 的 COL 或其 BCA 引用的 BCD）所得极大段，**954/954 终止且形状恒为 `C^(k-1) B^m`**；`num == 段内自有 BCD + 段外指针` 954/954；2615 个 BCA 槽仅 129 指向自身块内、1002 条 BCD 中 304 条被 ≥2 TD 共享；136 个 BCA 数组两两不重叠。强度判据：RTTI 区 `[0x7fa4d8,0x80efc8)` 84720 B / 21180 dword 全部有归属，未被覆盖且非零的 dword = **0**。

**④ 跨家族.** E1 15/15、E2 9/9 独立复现；审计 A1~A14 = TRUE 12 / PARTIAL 2 / FALSE 0，两个 PARTIAL 经 `m21` 复算成立并采纳，其「候选 2..7 = 22」被 `m21` 驳回（实测 98）。

**⑤ 自设断言作废 6 条**（COL 0x18 连续、间隙即 BCD 数组、CHD 紧邻每条 COL、pad=align16、段=一 TD 直方图、随机置换反控），0 进结论。

**落盘.** GOAL §1335 CR=337 / R14_COMMON §2.284 CR=1081 / LEAD_LOCK QZBA CR=137 / STATUS_BOARD 第 238 轮 CR=0。
