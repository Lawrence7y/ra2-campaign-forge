
---

## 🟢 R17 第 242 轮（2026-11-30）· VC6 RTTIBaseClassDescriptor 后两个 dword 首次普查（vdisp 恒 0 / attributes {0:991,2:7,9:4}）+ BCD_AMBIGUOUS 定律 2615/2615 零违例 + CHD bit0 定律 954/954 + 🔴 CHD bit2 判为静态不可判 + 9 个非连续块成因闭合（COMDAT 折叠，非 RTTI 损坏）

**主攻.** 承 R241 待办①②。全部数字由 `_r242_r17/m/m1..m17*.py` 实测，终态 `m16_final.py` **24 项断言 0 FAIL**，审计后 `m17_recheck.py` 三项复算。

**① 记录是完整 6 dword，后两个此前从未读过.** 布局 `[pTD +0][numContainedBases +4][mdisp +8][pdisp +0xc][vdisp +0x10][attributes +0x14]`。R238~R241 只读 +0..+0xc。实测 **vdisp(+0x10) 恒 0，1002/1002**；**attributes(+0x14) = {0:991, 2:7, 9:4}**，合计 1002。

**② BCD_AMBIGUOUS（bit1=0x2）定律，2615/2615 零违例（描述性等价，非因果）.** 对全部 2615 个 (记录, 引用类) 对：`attributes & 0x2` <=> 该类 BCA 里同一 pTypeDescriptor 出现在 **>=2 个不同 mdisp**。强化形式 `bit1 == (CHD bit0 AND md>=2)` 同样 2615/2615 零违例。7 条带 bit1 的记录 pTD 全是 `.?AUIUnknown@@`（mdisp 0/4/24/36/40/44/1728）；8 条 UUnknown 记录中唯一不带者 0x7fa9e8（mdisp=0，98 引用类各只列一次）。
**COMDAT 折叠键含第 6 dword**：attributes 跨引用类恒定 1002/1002；反控——元组降到 5 dword 时不同元组从 1002 掉到 999。

**③ CHD_MULTINHERITANCE（bit0=0x1）定律.** 值域 {0,1,5}。bit0 <=> 存在 mdisp!=0 的 BCA 记录：值 0 的 855 类 **0/855**、值 1 的 66 类 **66/66**、值 5 的 33 类 **33/33**。这是第一个对 CHD attributes 的精确字节判据（此前几轮只知直方图不知含义）。

**④ 零虚继承（否定结论）.** `pdisp == 0xffffffff` 1002/1002、`mdisp` 从不为 0xffffffff ⇒ 无虚基类 ⇒ CHD bit1（CHD_VIRTUALINHERITANCE）恒不置位，{0,1,5} 是 {0,1,4,5} 的真子集。排除「attributes==5 表示虚继承」的猜测。

**⑤ CHD bit2（0x4）有界搜索否定结论（非「静态不可判」证明；收口不再追）.** 33 类带 bit2。11 特征 × 6 比较符 × 取自全部 954 类的常数 = **534 个原子，命中 0**，最优仅 72/99（nslotunk > 2）；覆盖全部 33 的 108 个原子两两合取 **5778 对（跨特征 5133 + 同特征 645）命中 0**，三重合取 204156 组命中 0（m18）；E2 另一套特征独立 NOT FOUND。**边界声明（审计 A7f，已采纳）**：有界搜索否定 ≠ 证明，不能排除未纳入原子集的规则。根因：99 个 MI 类（66+33）**全部**存在 path>1 的 ambiguous 基类（66/66、33/33），教科书语义在字节上不可区分。**作废**本轮中途假设「bit2 <=> BCA 有重复 pTD」（33/33 命中但 attr=1 里 58 个也命中，R3c REFUTED）。

**⑥ R241 待办①闭合：9 个非连续块成因.** 严格判据（块槽位集合 ≠ 前 |B| 槽位）独立复现同一 9 类：AircraftClass / AnimClass / CStreamClass / DriveLocomotionClass / FactoryClass / HouseClass / VoxelAnimClass / `?$CComObject@VCDownloadEventSink@@@ATL@@` / `?$CComObject@VCNetUtilEventSink@@@ATL@@`。2615 个 BCA 槽 = **1002 本类块 + 1613 他类块**；9 个例外的 54 条"块外"记录**无一本类块拥有**（self=0/1613），宿主 731 槽为祖先类、882 槽为非祖先类 ⇒ **COMDAT 折叠 + 非连续 BCA 槽引用，不是 RTTI 损坏**。E1 独立复现（54 条 / 40 祖先 / 0 后代 / 14 跨家族）。

**⑦ bit3（0x8）孤例登记.** 4 条记录 attributes=9，`numContainedBases` 全为 0：0x7fa9d0(INoticeSink, mdisp=21784) / 0x7ff640(`?$VectorClass@H@@`) / 0x8005a0(StageClass, 36) / 0x808130(INoticeSource)。量少，只登记不给语义。

**⑧ 子代理.** E1（hy4 免费 / exec）独立复现全部普查 + 9 例外名单逐元素相同 + 54 条 stray 宿主分类；E2（hy4 免费 / exec）独立穷举 143574 判别式确认 NOT FOUND；A1（deepseek 只读 / audit）A1..A12 **全 PASS**，并提出 3 处表述订正，主会话 `m17_recheck.py` 逐条复算确认后已改写：(a) 判别式条数 1200→**534**（1200 是硬编码标签不是实测）、(b) 补强化形式 `bit1==(bit0 AND md>=2)` 零违例、(c) 纯口径反控与 CHD 无关（16 种子恒 2615/2615），有效反控须用门控口径（16 种子 2433..2452）。并发峰值 3 ≤ MAX_SUBAGENTS=3。A1 另指出 A3 定律两端都是记录级量、等价于「这 7 条记录带 bit1」不含因果（A3e），已写入正文界限。

**⑨ 防 OOM.** 全程 dword/cstr 点读，无整段 `.text` detail 反汇编；唯一全 `.text` 操作是用 `bytes.find` 数 E8 调用点（m8，单字节游标）。命令全部带 timeout，`pgrep -f ra2-campaign-forge` 收口 0 孤儿。

**落盘.** R14_COMMON **§2.288** CR 保持 **1081**；GOAL **§1339** CR 保持 **337**；LEAD_LOCK **QZBE** CR 保持 **137**；STATUS_BOARD 第 242 轮 CR 保持 **0**（开局 280 行 ≥ 260，先归档最早 2 段，ARCHIVE CR 保持 **2952**）。

**下轮优先（业务）**
  ① bit3 的 4 条孤例：与引用类的 CHD attributes / COL mdisp 对齐，判断是否为 ATL/WOL 事件汇类特有标记；
  ② 用 `attributes(+0x14)` 重跑 R241 COMDAT 折叠结论，补 6-dword 逐对严格比对（本轮只测了 5-dword=999 的降维）；
  ③ 1613 个异类宿主槽按宿主类聚合成表，检验「宿主必为祖先或 COMDAT 同族」的反例；
  ④ 次优先：F23/F35 grade 裁定（单独一卡 + 门禁回归）；⑤ C11 十二个永不 FAIL id 来历核验（先复测现态）。禁止元审计待办。
