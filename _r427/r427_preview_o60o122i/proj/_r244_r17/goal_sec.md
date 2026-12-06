
## §1341 R244（2026-11-30）· 目标三（gamemd.exe 静态本体）：COL 5 dword 用结构零重叠判据定证（0x18 口径 205 碰撞反证）+ 1235/1214/21 缺口闭合到 5 个无 COL 类型 + 34 无 COL 类型 29/5 零混合 + 三条陈旧口径撤回

承 R243 下轮优先①②。全部数字由 `_r244_r17/m/m0..m36*.py` 从 PE 字节实测，终态 `m36_concl.py` 6 项断言 0 FAIL、`m32_final.py` 12 项 0 FAIL、`m34_auditfix.py` 复核审计三条。

**① 新判据：结构零重叠定 COL = 5 dword（0x14）.** 两个结构不能共用同一 dword。把 1214 个 COL 按 S 字节铺开，与全部 BCA 数组起点 / CHD 起点 / COL 起点做区间相交：S=0x14 得 0/0/0；S=0x18 得 **205**/0/0。205 次相交全是「上一 COL 的第 6 dword 恰为下一类的 pBaseClassArray 首 dword」，逐条见证 0x7fa6a8→0x7fa6bc（`?$VectorClass@PAVTechnoClass@@`）、0x7fa6d8→0x7fa6ec（`?$VectorClass@PAVBombClass@@`）、0x7fa770→0x7fa784（`?$VectorClass@PBVCommandClass@@`）。**+0x14 不是 locator 字段**。

**② 5-dword 字段普查.** `+0x0` signature 恒 0（1214/1214）；`+0x4` 子对象偏移 `{0:954, 4:91, 8:78, 12:78, 24:6, 36:1, 40:1, 44:1, 1728:1, 21784:3}` 合计 1214、其中 0 恰 954；`+0x8` cdOffset 恒 0（1214/1214）；`+0xc` pTD；`+0x10` pCHD。260 个非零偏移**全部**是该类自身 BCA 中出现过的 mdisp（0 例外）。

**③ 1235 / 1214 / 21.** 以 (类, BCA mdisp) 为位置计全库 **1235** 个不同位置，实体 vtable **1214**，缺口 **21**，缺口落在 **5 个 pTD**：StageClass 9、FlasherClass 6、CComObjectRootEx@VCComMultiThreadModel@ATL 5、CComObjectRootBase@ATL 5、BounceClass 1——这 5 个 pTD 全库**无任何 COL、无自身 CHD/BCA**。缺口记录 26 条，ncont {0:21,1:5}、attr {0:25,9:1}。

**④ 34 个无 COL 类型的发射二分（零混合）.** BCA 的 pTD 全集 **988** = **954** 有自身 CHD/BCA + **34** 无。34 个逐个看其全部 (宿主, 偏移) 位置的发射率：**0/34 混合**。二分 **29 恒发射（676 位置；IUnknown 290、IPersist 90、IPersistStream 90、IRTTITypeInfo 78、IClassFactory 78 领先）/ 5 恒不发射（26 位置）**。正控：954 个类全部在偏移 0 发射（954/954）。

**⑤ 每类 COL 偏移集合 vs 自身 BCA mdisp 集合.** **939** 完全相等、**15** 真子集（6 个差 2、9 个差 1，差合计 21）、**0** 个 COL 偏移落在自身 BCA 之外（方向恒为 COL ⊆ BCA）。本轮 `m18_final.py` 曾把等式类数硬编码 933 造出假 FAIL，实测 **939**，硬编码作废。

**⑥ .text 侧只作聚合旁证.** 全 `.text` 线性扫 1,150,117 条，「mov [reg+disp], imm32 且 imm32 恰为 vftable VA」共 **3216** 条（含负位移 5：-8 四例、-4 一例；只统计 +disp 为 3211，审计指出该差额、m34 O1 复算确认为全量）。这 3216 条的 (pTD, 偏移) 键 **100% 是真实 COL 对（0 例外）**；按 (类, 偏移) 只覆盖 **865/1214**。**未建立**：39 条 `(COL 偏移=4, 存储位移=0)` 的站点归属——审计 20/39、主会话 48B 窗口 12/39，m35 窗口敏感性 16B→2、32B→9、48B→12、64B→18、96B→24、128B→28 非平台，判为窗口伪影、登记有界否定。

**⑦ 撤回清单.** (a) `m10` R2/R3 两侧同源、属同义反复，不作证据（m18 A9 vacuity ledger 保留）；(b) `m7`/`m8` 的 polymorphic 定义（mdisp==0）等价于「是类」，由 m12 的 34 类型普查取代；(c) `m18` A3 硬编码 933 与 A7b「位移 ⊆ COL 偏移」（64 个位移是嵌入成员偏移）；(d) `m15` 的按位移负控（位移全类共享，且 4/8 计数为 0 系 capstone 十进制打印未解析，m17 修正后 0/4/8/12/1728 依次 2187/278/283/290/3）；(e) `m20` 漏写循环推进致死循环，已 kill 无孤儿，结论由 m21 重做。以上 FAIL 断言 0 进结论。

**⑧ 陈旧台账定位.** `R14_COMMON` 2.127.2（第 11361 行）「COL 24 字节布局 … +20 pSelf」与 ① 的 205 碰撞实证冲突；第 16740 行「+0 pSelf / +4 pSelf」、第 11635 行「+0x14 为 pSelf」同理不成立（+0 恒 0 是 signature，+4 取值含 4/8/12/24/1728/21784，不可能是指针）。本轮只登记不改写历史节，新一律以本节 ①② 为准。

**⑨ 未取得（有界）.** ① 5 个无 COL 类型为何不发射 vfptr——4 条候选谓词无一 4/4 命中且假阳为 0；② 39 条 (4,0) 站点归属；③ BCD attributes bit3 语义仍停在 R243 边界。

**终态.** R14_COMMON §2.290 CR 1081 / GOAL §1341 CR 337 / LEAD_LOCK **QZBG** CR 137 / STATUS_BOARD 第 244 轮 CR 0（开局 276 行 ≥ 260，归档最早 2 段至 BOARD_ARCHIVE，归档 CR 2952）。子代理 #R244-E1（hy4 免费 / exec / 4 回合 / 82 秒 / 无 OVERTIME）、#R244-A1（deepseek 只读 / 3 回合 / 1139 秒 / **OVERTIME 18.98 分 vs 预算 8.0**，如实登记）。
