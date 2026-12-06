## QZBA · R238（2026-11-30）· symbols.json 选表规则根因 + Locomotion 三表 adjustor 链 12/12 + RTTI 记录块定律（2216 记录、0 未解释 dword）

**主攻.** ①`symbols.json` 的 `vtable_va` 由「该 TD 全部 COL 的全部字面存储位置上 `vt=位置+4` 的最长 .text run」决定（954/954、并列 0、反序 0 改变），`col_va` 由「地址最小 COL」决定（954/954）⇒ 88 条 `dword(vt-4)!=col_va` 88/88 是同一 TD 的另一条 COL（82 条 mdisp 0、6 条 mdisp 4 全为 Locomotion）。②12 个 Locomotion 三表 `{0,4,24}`/`{10|12,50,8}`，主表 122 槽、ILo 600 槽；主表 slot-0 7 函数、ILo slot-0 7 thunk；12/12 ILo thunk = `sub [esp+4],4 ; jmp 主表 slot-0`、6/6 piggyback = `sub [esp+4],0x18 ; jmp 同目标` ⇒ 调整量 == COL.mdisp；12/12 构造器同函数双写（间隔 6×11、9×1）。③RTTI 尾部 `end=bca+4*num`，`chd=end+4`(240)/`end+8`(714)，pad 恒非零、chd%8==0、主 COL==chd+0x10、一 TD 一 (chd,bca,num) 全 954/954；记录块自 bca−0x18 沿 0x18 下走，954/954 终止且形状 `C^(k-1)B^m` 954/954；`num==自有+段外` 954/954；2615 BCA 槽仅 129 指自身块、304/1002 BCD 被共享、136 数组零重叠；RTTI 区 21180 dword 未解释非零 = 0。

**跨家族.** E1 15/15 PASS（`e1/RAW.txt`）；E2 9/9 PASS（`e2/REPORT.md`）；审计 `audit/VERDICT.md` A1~A14 TRUE 12 / PARTIAL 2 / FALSE 0，两 PARTIAL 经 `m21` 复算采纳（A3 分母口径、A7 主/非主 COL 方位），其「候选 2..7 = 22」经 `m21` 驳回（实测 98，属其自身直方图亦只加出 23）；A9/A10/A12/A14 四条附加事实 `m21` P3~P6 复算一致。

**自设断言作废 6 条.** COL 0x18 连续（0/94）、间隙即 BCD 数组（0/94）、CHD 紧邻每条 COL（0/1214）、pad=align16（402/954）、段=一 TD 直方图、随机置换反控（83/94 误通过，改逆序 94/94）。

**字节锚.** `0x7fb4c0` 主 COL / `0x7fb4b0` CHD(num 0x12, bca 0x7fb460) / `0x7fb448` 自有 BCD(自身 TD, ncont 17, mdisp 0, pdisp −1) / `0x4b4d90` `836c240404e986a9ffff` / `0x4b4dc0` `836c240418e956a9ffff` / `0x5170ce` `c706c0ae7e00c74604f4ad7e00` / 88 例 AbstractClass `vt=0x7e1f50` `dword(vt-4)=0x7fb118`(mdisp 0) vs `col_va=0x7fafd8`(mdisp 12)。

**纪律.** 无整段 detail；点读 + 命中点单指令解码；`pgrep -f _r238_r17` 收口 0；子代理并发峰值 3 ≤ MAX_SUBAGENTS。

**下轮.** ①236 个空自有块单 COL TD 的 BCD 归属；②共享 95 次那条 BCD 的语义；③`CBBBBBBBBBBBB`/`CCCBBBBBBBB` 两个超长块 TD 定体；④34 个纯接口名 ↔ BCD 对应（988−954）；⑤门禁 C16/C16b 一次重钉（本轮已把 15 个未钉节连 §2.284 一并钉入）。
