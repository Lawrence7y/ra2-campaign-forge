
## 🟢 R17 第 244 轮（2026-11-30）· COL 5 dword 用「结构零重叠」判据定证（0x18 口径 205 处碰撞反证）+ 1235/1214/21 缺口闭合到 5 个无 COL 类型 + 34 无 COL 类型 29/5 零混合 + 五条自我订正撤回

**主攻.** 承 R243 下轮优先①②。全部数字由 `_r244_r17/m/m0..m36*.py` 从 PE 字节实测；终态 `m36_concl.py` 6 项断言 **0 FAIL**、`m32_final.py` 12 项 **0 FAIL**、`m34_auditfix.py` 复核审计三条。

**① 新判据「结构零重叠」定 COL = 0x14（不再依赖铺砌拟合）.** 两个结构不能共用 dword。1214 个 COL 按 S 字节铺开，与全部 BCA 数组起点 / CHD 起点 / COL 起点做区间相交：**S=0x14 → 0 / 0 / 0**；**S=0x18 → 205 / 0 / 0**。205 次相交全部是「上一 COL 的第 6 dword 恰为下一类的 pBCA 首 dword」，逐条见证 `0x7fa6a8`→`0x7fa6bc`（`?$VectorClass@PAVTechnoClass@@`）、`0x7fa6d8`→`0x7fa6ec`（`?$VectorClass@PAVBombClass@@`）、`0x7fa770`→`0x7fa784`（`?$VectorClass@PBVCommandClass@@`）。**COL+0x14 不是 locator 字段。**

**② 5-dword COL 字段普查.** signature(+0) 恒 0（**1214/1214**）；offset(+4) `{0:954, 4:91, 8:78, 12:78, 24:6, 36:1, 40:1, 44:1, 1728:1, 21784:3}` 合计 **1214**、其中 0 恰 **954**（每类一个 primary）；cdOffset(+8) 恒 0（**1214/1214**）；pTD(+0xc)、pCHD(+0x10)。260 个非零偏移**全部**是该类自身 BCA 出现过的 mdisp（**0 例外**）。

**③ vfptr 位置集合（R243 待办①②闭合）.** 以 (类, BCA mdisp) 为位置：全库 **1235** 个不同位置，实体 vtable **1214**，缺口 **21**。21 个缺口全落在 **5 个 pTD**，且这 5 个全库**无任何 COL、无自身 CHD/BCA**：`?AVStageClass@@` 9、`?AVFlasherClass@@` 6、`?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@` 5、`?AVCComObjectRootBase@ATL@@` 5、`?AVBounceClass@@` 1。缺口记录 26 条，ncont `{0:21, 1:5}`、attr `{0:25, 9:1}`。

**④ 34 个无 COL 类型的 29/5 二分，零混合.** BCA 的 pTD 全集 **988** = **954** 有自身 CHD/BCA + **34** 无。34 个逐个统计其全部 (宿主, 偏移) 位置的发射率：**0/34 混合**。**29 个恒发射（676 位置；IUnknown 290 / IPersist 90 / IPersistStream 90 / IRTTITypeInfo 78 / IClassFactory 78 领先）/ 5 个恒不发射（26 位置）**。正控：954 个类全部在偏移 0 发射（954/954）。⇒ **「无 CHD ⇒ 无 vtable」被否证**（IUnknown 等纯接口确实发射）。

**⑤ 每类 COL 偏移集合 vs 自身 BCA mdisp 集合.** **939** 完全相等 / **15** 真子集（6 个差 2、9 个差 1，差合计 21）/ **0** 个 COL 偏移落在自身 BCA 外（方向恒 COL ⊆ BCA）。本轮 `m18_final.py` 曾把等式类数硬编码 933 造出假 FAIL，实测 **939**，该硬编码作废。

**⑥ .text 侧只作聚合旁证（含审计对账）.** 全 `.text` 线性扫 1,150,117 条指令，`mov [reg+disp], imm32` 且 imm32 恰为 vftable VA 共 **3216** 条（含负位移 5：-8 四例、-4 一例；只统计 `+disp` 为 3211，审计指出该差额、m34 O1 复算确认为全量）。这 3216 条的 (pTD, 偏移) 键 **100% 是真实 COL 对（0 例外）**；按 (类, 偏移) 只覆盖 **865/1214**。**未建立**：39 条 `(COL 偏移=4, 存储位移=0)` 站点归属——审计 20/39、主会话 48B 窗口 12/39，m35 窗口敏感性 16B→2 / 32B→9 / 48B→12 / 64B→18 / 96B→24 / 128B→28 非平台 ⇒ **窗口伪影，登记为有界否定**。

**⑦ 五条自我订正撤回.** (a) `m10` R2/R3 两侧同源属同义反复，不作证据（m18 A9 vacuity ledger 保留）；(b) `m7`/`m8` 的 polymorphic=mdisp0 定义等价「是类」，由 m12 取代；(c) `m18` A3 硬编码 933 与 A7b「位移 ⊆ COL 偏移」（64 个位移系嵌入成员偏移）；(d) `m15` 按位移做负控（位移全类共享；4/8 计数为 0 系 capstone 十进制打印未解析，m17 修正后 0/4/8/12/1728 依次 2187/278/283/290/3）；(e) `m20` 漏写循环推进致死循环，已 kill 确认无孤儿，结论由 m21 重做。上述 FAIL 断言 **0 进结论**。

**⑧ 陈旧台账定位（只登记不改写历史节）.** `R14_COMMON` 2.127.2（第 11361 行）「COL 24 字节布局 … +20 pSelf」与 ① 冲突；第 16740 行「+0 pSelf / +4 pSelf」、第 11635 行「+0x14 为 pSelf」同理不成立（+0 恒 0 是 signature；+4 取值含 4/8/12/24/1728/21784，不可能是指针）。

**⑨ 子代理与防 OOM.** #R244-E1（hy4 免费 / exec / 4 回合 / 82 秒 / 无 OVERTIME）独立复现 COL 1214 / vtable 1214 / 类 954 / `COL−distinct mdisp` 直方图 `{-2:6, -1:9, 0:939}` / 21 空缺名单，并主动报告差异；主会话 m22 逐档复算全中。E1 另报「COL 的 pSelf(+0x14) 读到 0」——m23 复算为 1009 零 / 205 非零，确认该字段根本不存在（E1 只看到零值那批）。#R244-A1（deepseek 只读 / 3 回合 / 1139 秒 / **OVERTIME 18.98 分 vs 预算 8.0**，如实登记）提三条：3211→3216、m19 B2 应判 FAIL、m18 残留硬编码——m34 全部复算采纳（其 20/39 主会话只复现 12/39，按 m35 判为窗口伪影）。全程 dword/cstr 点读，`disasm_lite` 64KB 分块无 detail；单命令带 timeout，收口 `ps` 无孤儿；并发峰值 2 ≤ MAX_SUBAGENTS。

**门禁复测.** `check_disc.py` 现态 **0 FAIL**（exit 0）；C16 地板表重钉至 **278** 节，表 sha 前 16 位待写盘后实测。

**落盘.** R14_COMMON **§2.290** CR 1081；GOAL **§1341** CR 337；LEAD_LOCK **QZBG** CR 137；STATUS_BOARD 第 244 轮 CR 0（开局 276 行 ≥ 260，先归档最早 2 段至 BOARD_ARCHIVE，归档 CR 2952）。

**下轮优先（业务）**
  ① 5 个无 COL 类型改用「代码是否实例化」取证：在 `.text` 找对 StageClass/FlasherClass/BounceClass 的构造调用点，判定是否只作非虚基类使用（有界搜索，非证明）
  ② 15 个「COL 偏移真子集」类逐个核对其 21 个缺口是否为同一模式
  ③ 349 个「有 COL 但无立即数引用」的 vtable 是否由 `lea reg,[vftable]` 或数据表间接引用（换判据再测）
  ④ 次优先：F23/F35 grade 裁定（单独一卡 + 门禁回归）；⑤ 次优先：C11 现态 0 FAIL、12 landable ids 钉住无漂移，可结项
