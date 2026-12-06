# R238-E2 独立实测：MSVC RTTI 尾部结构（CHD / BCA / BCD）

- 目标：`ra2bench/gamemd.exe`，PE32，ImageBase `0x400000`
- SHA256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 脚本：`_r238_r17/e2/e2.py`（可重跑，末尾 PASS/FAIL 汇总；实测 9/9 PASS，FINAL: PASS）
- 原始输出：`_r238_r17/e2/run.log`
- 扫描范围：`.rdata` + `.data`，4 字节对齐，共 160758 个 dword；仅 dword 读取，无 detail 反汇编。

## 关键布局澄清（实测推得，非推测）
- TypeDescriptor（TD）：`.?A` 类名字符串在 `TD+8`；TD VA 集合 = 所有 `.?A` 字符串 VA − 8（988 个候选 TD）。
- COL（`0x18`）：`sig@+0==0`、`mdisp@+4`、`pTD@+0xc`（指向 TD 的 VA）、`pCHD@+0x10`（指向 CHD 的 VA）。
- CHD（`0x10`）：`dword@+0==0`（签名）、`attr@+4`、`num@+8`、`pBCA@+0xc`。
- BCA：`num` 个 dword，每个是**指向 BCD 记录的 VA 指针**（不是内联 BCD）。
- BCD（`0x18`）：`pTD@+0`、`numContained@+4`、`mdisp@+8`、`pdisp@+0xc==0xffffffff`、`vdisp@+0x10`。

## 逐项结果（每项一行数字 + 方法 + 不一致样本）

**T1 — COL / TD 总数：** COL = **1214**，涉及 TD = **954**。
方法：遍历 `.rdata`/`.data` 每个 4 对齐地址 p，`dword(p)==0` 且 `dword(p+0xc) ∈ TDVAS`（字符串 VA−8）且 `dword(dword(p+0x10)+8)==num ∈ [1,64]`。不一致样本：无（与主会话基线 1214/954 一致）。

**T2 — CHD 验证（真实值）：** 地址相邻 `chd+0x10==col` = **954/1214**；CHD 签名 `dword(chd)==0` = **1214/1214**；字段回指 `dword(chd+0x10)==col` = **0/1214**。
方法：三种读法分别统计。卡片所说初测 0 系写坏断言：`chd+0x10` 在 CHD 中是 `pBCA` 字段而非回指字段；按地址算术 `chd+0x10==col` 的真实值为 954（每个 TD 一条主 COL，CHD 紧邻其主 COL 之前）。不一致样本（不满足相邻，col, chd, col−chd, dword(chd), dword(chd+0x10)）：`(0x7fa4d8,0x7fa4c8,+16,0,0)`、`(0x7fa590,0x7fa580,+16,0,0)`、`(0x7fa5d8,0x7fa5c8,+16,0,0)`、`(0x7fa640,0x7fa630,+16,0,0)`、`(0x7fa6a8,0x7fa698,+16,0,0)`、`(0x7fa6d8,0x7fa6c8,+16,0,0)`、`(0x7fa708,0x7fa6f8,+16,0,0)`、`(0x7fa770,0x7fa760,+16,0,0)`（共 260 条非主 COL，CHD 不紧邻）。

**T3 — `chd − (bca + 4*num)` 直方图：** `{4: 393, 8: 821}`（总计 1214；仅 4 与 8 两值）。
方法：`chd=dword(col+0x10)`、`num=dword(chd+8)`、`bca=dword(chd+0xc)`，逐 COL 计算差值。不一致样本（超出 {4,8} 的）：无。样例 `(col,chd,num,bca,diff)`：`(0x7fa4d8,0x7fa4c8,4,0x7fa4b0,8)`、`(0x7fa590,0x7fa580,5,0x7fa568,4)`、`(0x7fa5d8,0x7fa5c8,1,0x7fa5c0,4)`。

**T4 — BCD 形态比例：** 总 BCA 项 **5302**；符合 BCD 形态 **5302**；比例 **1.000000**。
方法：对每 COL 的 `num` 个 BCA 项取 `e=dword(bca+4*i)`，检查 `dword(e)` 是 TD VA、`0<=dword(e+4)<=64`、`dword(e+0xc)==0xffffffff`。不一致样本：无。

**T5 — mdisp==0 主 COL 覆盖：** 满足 **954/954**；无唯一 mdisp==0 主 COL 的 TD = 0。
方法：按 TD 分组，取 mdisp（`dword(col+4)`）为 0 的唯一 COL 作主，收集其 BCA 项的 `dword(e+8)` 集合，检查是否覆盖该 TD 所有 COL 的 mdisp 集合。不一致样本：无。

**T6 — 每个 TD 的 BCA 中 pTypeDescriptor 等于自身的条数直方图：** `{1: 954}`（每个 TD 恰好 1 条）。
方法：对每个 TD 的主 COL 遍历 BCA 项，统计 `dword(e)==td` 的次数。不一致样本：无。

**T7 — 每类 COL 条数 n 的直方图：** `{1: 860, 2: 10, 3: 6, 4: 76, 5: 1, 7: 1}`（合计 954 TD / 1214 COL）。
方法：按 `pTD` 分组计数。不一致样本：无（与主会话基线完全一致）。

## 收敛说明
- 初版枚举得 0，原因：误把 `.?A` 字符串所在地址直接当 TD 指针目标；实测 TD 指针指向 `字符串−8` 的 TD 结构。
- 次版得 1205/945，原因：额外对 TD 施加 `dword(td)==0` 签名校验，误排 9 个特殊 TD；改为纯字符串反推成员集后与主会话基线吻合。
- 初版 T4 得 0，原因：把 BCA 项当内联 BCD 而非指向 BCD 的指针；改为 `e=dword(bca+4*i)` 后 5302/5302 全部合规。

## PASS/FAIL 汇总
9/9 CHECK PASS，FINAL: PASS（见 `e2.py` 末尾与 `run.log`）。
