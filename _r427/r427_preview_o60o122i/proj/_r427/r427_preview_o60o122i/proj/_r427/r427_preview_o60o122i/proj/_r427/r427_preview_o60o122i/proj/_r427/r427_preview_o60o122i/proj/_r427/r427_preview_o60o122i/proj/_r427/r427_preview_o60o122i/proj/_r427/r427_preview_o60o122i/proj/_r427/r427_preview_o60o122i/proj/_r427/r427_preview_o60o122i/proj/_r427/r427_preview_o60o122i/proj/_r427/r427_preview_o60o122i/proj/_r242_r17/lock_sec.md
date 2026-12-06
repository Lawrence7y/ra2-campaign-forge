
## QZBE · R242（2026-11-30）· VC6 RTTI 记录后两个 dword（vdisp/attributes）+ BCD_AMBIGUOUS 定律 2615/2615 + CHD bit0 定律 954/954 + CHD bit2 静态不可判（否定结论）+ 9 个非连续块成因闭合（COMDAT 折叠，非 RTTI 损坏）+ bit3 四孤例登记

**① 记录是完整 VC6 RTTIBaseClassDescriptor（6 dword）.** 布局 `[pTD +0][numContainedBases +4][mdisp +8][pdisp +0xc][vdisp +0x10][attributes +0x14]`。R238~R241 只读过 +0..+0xc，后两个 dword 从未普查。实测 **vdisp 恒 0（1002/1002）**，**attributes = {0:991, 2:7, 9:4}**。

**② BCD_AMBIGUOUS（bit1=0x2）定律（描述性等价，非因果）.** 2615 个 (记录, 引用类) 对：`attributes & 0x2` <=> 该类 BCA 里同一 pTD 出现在 >=2 个不同 mdisp。**2615/2615 零违例**。7 条带 bit1 的记录 pTD 全是 `.?AUIUnknown@@`（mdisp 0/4/24/36/40/44/1728）；8 条 UUnknown 记录中唯一不带者 0x7fa9e8（mdisp=0，98 引用类各列一次）。attributes 跨引用类恒定 1002/1002 ⇒ COMDAT 折叠键包含第 6 dword（反控：5 dword 元组只有 999 组）。

**③ CHD_MULTINHERITANCE（bit0=0x1）.** 值域 {0,1,5}。bit0 <=> 存在 mdisp!=0 的 BCA 记录：0/855、66/66、33/33 全对。

**④ 零虚继承.** `pdisp == 0xffffffff` 1002/1002、`mdisp` 从不为 0xffffffff ⇒ CHD bit1（CHD_VIRTUALINHERITANCE）恒不置位，{0,1,5} 是 {0,1,4,5} 的真子集；排除「5 表示虚继承」。

**⑤ CHD bit2（0x4）有界搜索否定结论（非证明，收口不再追）.** 33 类带 bit2；534 个原子判别式 0 命中、最优 72/99；覆盖全部 33 的 108 个原子两两合取 **5778 对（跨 5133 + 同 645）0 命中**、三重合取 204156 组 0 命中。**边界**：有界搜索否定，非「静态不可判」证明，E2 另穷举 143574 个亦 NOT FOUND。原因：99 个 MI 类全部存在 path>1 的 ambiguous 基类（66/66、33/33），教科书语义不可区分。作废假设「bit2 <=> BCA 有重复 pTD」（33/33 命中但 attr=1 里 58 个也命中）。

**⑥ R241 待办①闭合.** 9 个类的严格判据（块槽位集合 ≠ 前 |B| 槽位）独立复现为同一名单。2615 个 BCA 槽 = 1002 本类 + 1613 他类；9 个例外的 54 条"块外"记录无一本类块拥有（self=0/1613），宿主 731 槽祖先 / 882 槽非祖先 ⇒ COMDAT 折叠所致，非 RTTI 损坏。

**⑦ bit3（0x8）孤例.** 4 条（attributes=9），numContainedBases 全 0：0x7fa9d0(INoticeSink,21784)/0x7ff640(`?$VectorClass@H@@`)/0x8005a0(StageClass,36)/0x808130(INoticeSource)。只登记不结论。

**终态.** `_r242_r17/m/m16_final.py` 24 项断言 0 FAIL；审计后 `m17_recheck.py` 三项复算（534 / 强化形式 2615-0 / 纯口径反控恒真改门控口径 2433..2452）。R14_COMMON §2.288 CR 1081 / GOAL §1339 CR 337 / LEAD_LOCK QZBE CR 137 / STATUS_BOARD 第 242 轮 CR 0（开局 280 行先归档 2 段，ARCHIVE CR 2952）。

**下轮优先（业务）.** ① bit3 四孤例与引用类 CHD/COL mdisp 对齐；② 用新字段重跑 COMDAT 6-dword 逐对比（补 C2 的 6-dword 侧）；③ 1613 个异类宿主槽按宿主类聚合成表并找反例；④ F23/F35 grade 裁定（单独一卡+门禁回归）；⑤ C11 十二个永不 FAIL id 来历核验（先复测现态）。禁止元审计待办。
