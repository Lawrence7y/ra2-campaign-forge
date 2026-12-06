
## QZBG · R244（2026-11-30）· 静态本体（COL 5 dword 结构零重叠定证 + 0x18 口径 205 碰撞反证 + 1235/1214/21 缺口闭合到 5 个无 COL 类型 + 34 无 COL 类型 29/5 零混合 + 三条陈旧口径撤回）

**① 新判据「结构零重叠」定 COL = 0x14.** 两个结构不能共用 dword。1214 个 COL 按 S 字节铺开与全部 BCA/CHD/COL 起点求交：S=0x14 → 0/0/0；S=0x18 → **205**/0/0。205 次相交全部是「上一 COL 的第 6 dword 恰为下一类的 pBCA 首 dword」，见证 0x7fa6a8→0x7fa6bc（`?$VectorClass@PAVTechnoClass@@`）、0x7fa6d8→0x7fa6ec（`?$VectorClass@PAVBombClass@@`）、0x7fa770→0x7fa784（`?$VectorClass@PBVCommandClass@@`）。**COL+0x14 不是字段**（m30/m32/m33）。

**② 5-dword COL 字段普查.** signature(+0) 恒 0（1214/1214）；offset(+4) `{0:954, 4:91, 8:78, 12:78, 24:6, 36:1, 40:1, 44:1, 1728:1, 21784:3}` 合计 1214、0 恰 954；cdOffset(+8) 恒 0（1214/1214）；pTD(+0xc)、pCHD(+0x10)。260 个非零偏移全部是该类自身 BCA 出现过的 mdisp（0 例外）。

**③ vfptr 位置集合（R243 待办①②闭合）.** (类, BCA mdisp) 位置全库 **1235**；实体 vtable **1214**；缺口 **21**，全落在 5 个 pTD 上：StageClass 9、FlasherClass 6、CComObjectRootEx@VCComMultiThreadModel@ATL 5、CComObjectRootBase@ATL 5、BounceClass 1——5 个全库无 COL、无自身 CHD/BCA。缺口记录 26 条，ncont {0:21,1:5}、attr {0:25,9:1}。

**④ 34 个无 COL 类型 29/5 二分、零混合.** BCA 的 pTD 全集 **988** = **954** 有自身 CHD/BCA + **34** 无。34 个逐个统计其全部位置的发射率：**0/34 混合**；**29 恒发射（676 位置，IUnknown 290 / IPersist 90 / IPersistStream 90 / IRTTITypeInfo 78 / IClassFactory 78 领先）/ 5 恒不发射（26 位置）**。正控：954 个类全部在偏移 0 发射（954/954）。**34 个里有 29 个（含 IUnknown 这类纯接口）确实发射 vtable**，故「无 CHD ⇒ 无 vtable」是错的——这条否证了 R243 遗留的自然猜测。

**⑤ 每类 COL 偏移集合 vs 自身 BCA mdisp 集合.** 939 完全相等 / 15 真子集（6 差 2、9 差 1，差合计 21）/ **0** 个 COL 偏移落在自身 BCA 外（方向恒 COL ⊆ BCA）。`m18_final.py` 曾硬编码 933 造出假 FAIL，实测 939，硬编码作废。

**⑥ .text 只作聚合旁证（含审计对账）.** 全 `.text` 1,150,117 条指令，「`mov [reg+disp], imm32` 且 imm32 恰为 vftable VA」共 **3216** 条（负位移 5：-8 四例、-4 一例；只统计 +disp = 3211，审计指出差额、m34 O1 复算确认为全量）。这 3216 条的 (pTD, 偏移) 键 **100% 真实 COL 对（0 例外）**；按 (类, 偏移) 覆盖 **865/1214**。**未建立**：39 条 `(COL 偏移=4, 存储位移=0)` 站点归属——审计 20/39、主会话 48B 窗口 12/39，m35 敏感性 16B→2 / 32B→9 / 48B→12 / 64B→18 / 96B→24 / 128B→28 非平台 ⇒ 窗口伪影，登记有界否定。

**⑦ 撤回（自我订正五条）.** (a) `m10` R2/R3 两侧同源、同义反复，不作证据（m18 A9 vacuity ledger 保留）；(b) `m7`/`m8` 的 polymorphic=mdisp0 定义等价「是类」，由 m12 取代；(c) `m18` A3 硬编码 933 与 A7b「位移 ⊆ COL 偏移」（64 个位移为嵌入成员偏移）；(d) `m15` 按位移负控（位移全类共享；4/8 计数 0 系 capstone 十进制打印未解析，m17 修正后 0/4/8/12/1728 依次 2187/278/283/290/3）；(e) `m20` 漏写循环推进致死循环，已 kill 确认无孤儿，结论由 m21 重做。上述 FAIL 断言 **0 进结论**。

**⑧ 陈旧台账定位（只登记不改写）.** `R14_COMMON` 2.127.2 第 11361 行「COL 24 字节 … +20 pSelf」与 ① 冲突；第 16740 行「+0 pSelf / +4 pSelf」、第 11635 行「+0x14 为 pSelf」同理不成立（+0 恒 0 = signature；+4 取值含 4/8/12/24/1728/21784，不可能是指针）。历史节按 CR/地板纪律冻结，新一律以 ①② 为准。

**⑨ 未取得（有界否定）.** ① 5 个无 COL 类型不发射 vfptr 的成因——4 条候选谓词（ncont==0 / 宿主数 / attr bit3 / 是否被代码引用）无一 4/4 命中且假阳 0；② 39 条 (4,0) 站点归属；③ BCD attributes bit3 语义仍停在 R243 边界。

**⑩ 子代理与防 OOM.** #R244-E1（hy4 免费 / exec / 4 回合 / 82 秒 / 无 OVERTIME）独立复现 COL 1214 / vtable 1214 / 类 954 / `COL−distinct mdisp` 直方图 {-2:6, -1:9, 0:939} / 21 空缺名单（Stage/Flasher/Bounce/CComObjectRoot 两例）并主动报告差异；主会话 m22 逐档复算全中。E1 另报「COL 的 pSelf(+0x14) 读到 0」——主会话 m23 复算为 1009 零 / 205 非零，确认该字段根本不存在（E1 只看了零值那批）。#R244-A1（deepseek 只读 / 3 回合 / 1139 秒 / **OVERTIME 18.98 分 vs 预算 8.0**，如实登记）提三条：3211→3216、m19 B2 应判 FAIL、m18 残留硬编码——m34 全部复算采纳（O2b 的 20/39 主会话只复现 12/39，按 m35 判为窗口伪影）。全程 dword/cstr 点读，未开 capstone detail、未对 `.text` 全段 detail，`disasm_lite` 64KB 分块；单命令带 timeout，收口 `ps` 无孤儿；并发峰值 2 ≤ MAX_SUBAGENTS。
