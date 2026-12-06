
## 2.288 R242 · gamemd.exe 静态本体：VC6 RTTI 两个从未读过的 dword（vdisp / attributes）普查 + BCD_AMBIGUOUS 定律 2615/2615 + CHD bit2 判定为静态不可判

**主攻.** 承 R241 待办①（9 个非连续块成因）与待办②（CHD attributes 语义），全部数字由 `_r242_r17/m/m1..m16*.py` 一次跑通实测，终态 24 项断言 0 FAIL（`m16_final.py`）。

**① 记录是 VC6 RTTIBaseClassDescriptor 全 6 dword，此前只读过前 4 个.** 记录 0x18 字节布局 `[pTypeDescriptor +0][numContainedBases +4][mdisp +8][pdisp +0xc][vdisp +0x10][attributes +0x14]`。R238~R241 只读了 +0..+0xc，后两个字段从未普查。实测：**vdisp(+0x10) 恒为 0，1002/1002**；**attributes(+0x14) 取 {0:991, 2:7, 9:4}，合计 1002**。这两个数是本轮之前全部台账里不存在的字节事实。

**② BCD_AMBIGUOUS（bit1 = 0x2）定律，2615/2615 零违例（描述性等价，非因果）.** 对全部 2615 个 (记录, 引用类) 对：`BCD attributes & 0x2` 成立 **<=>** 该类的 BCA 里同一个 pTypeDescriptor 出现在 **>=2 个不同 mdisp** 上。实测 2615/2615 一致，违例 0（`m16` F2a）。7 条带 bit1 的记录的 pTD 全部是 `.?AUIUnknown@@`，mdisp 分别为 4/0/1728/24/36/40/44；8 条 UUnknown 记录里唯一不带 bit1 的是 mdisp=0、被 98 个类引用的 0x7fa9e8（每个引用类只列它一次，故不ambiguous）。**界限（审计 A3e 指出、主会话采纳）**：由于 attributes 跨引用类恒定，该定律两端都是记录级量，因此它等价于「这 7 条记录带 bit1」，只说明 `md>=2` 条件恰与 bit1 选中同一 7 条记录，**不构成因果解释**。
**强化形式（审计 A1 提出、主会话 m17 复算确认）**：`bit1 == (CHD bit0 AND 同类同 pTD 出现在 >=2 mdisp)`，同样 2615/2615 零违例。**反控**：该定律的纯口径与 CHD attributes 无关（16 个种子置换后恒为 2615/2615，m17 Q3a 实测 distinct=1），因此有效的反控必须用门控口径——把 bit0 置换后再与 md>=2 取合，16 个种子得 2433..2452（全部 < 2615，m17 Q3b），说明判据依赖真实的 bit0 位值。R242 初稿把 2438 当作纯口径反控是错的，已按审计意见订正。

**③ BCD attributes 跨引用类恒定 ⇒ 记录级 COMDAT 折叠.** 1002 条记录每条的 attributes 在其全部引用类上完全相同（1002/1002，违例 0）。**反控**：把记录元组从 6 dword 降到 5 dword，不同元组数从 1002 掉到 999 —— 少读这两个 dword 会丢掉 3 组区分度（C2 正控）。这解释了 R241「COMDAT 折叠精确性（6-dword 两两不同 1002）」的真正原因：第 6 dword 参与了折叠键。

**④ CHD_MULTINHERITANCE（bit0 = 0x1）定律，全班 954/954 精确.** CHD attributes 值域实测 {0, 1, 5}，三个值都是 0x4 或 0x1 的子集组合。值 0 的 855 个类「BCA 里所有记录 mdisp==0」（0/855 反例）；值 1 的 66 个与值 5 的 33 个「至少一条记录 mdisp!=0」（66/66、33/33）。即 **bit0 <=> 该类存在非零 mdisp 的记录**，这是本轮拿到的第一个对 CHD attributes 的精确字节判据（前几轮只知道直方图 {0:855, 1:66, 5:33} 而不知其含义）。

**⑤ 无虚继承：CHD bit1（0x2，CHD_VIRTUALINHERITANCE）在全镜像不出现.** `pdisp(+0xc)` 对 1002/1002 条记录恒为 `0xffffffff`（= -1，MSVC 表示"无 vbptr 位移"），且 `mdisp` 从不为 `0xffffffff`（即不存在"无直接偏移"的记录）。MSVC 用 `mdisp==-1 && pdisp!=-1` 表示虚基类，两条都不成立 ⇒ **本镜像零虚继承**，因此观测到的 {0,1,5} 是理论值域 {0,1,4,5} 的真子集，bit1 恒为 0。这同时排除了「attributes==5 表示有虚基类」这一常见猜测。

**⑥ CHD bit2（0x4，CHD_AMBIGUOUS）本轮取得有界搜索的否定结论（非证明）.** 33 个类带 bit2。穷举 **11** 个整数特征（num / ncol / nbase / maxmd / nunz / ndist / maxcolmd / ncolnz / nunk / nslotunk / nrec）× 6 个比较符 × 取自全部 954 个类的常数 = **534** 个原子判别式，**命中 0**；最优单一判别式只有 72/99 一致（nslotunk > 2）。再对覆盖全部 33 的 108 个原子做两两合取：**5778 对（跨特征 5133 + 同特征 645），命中 0**；三重合取 204156 组，命中 0（`m18_bounded.py`）。跨家族执行员 E2 使用另一套特征独立得 NOT FOUND。**边界声明（审计 A7f 指出、主会话采纳）**：这是**有界搜索的否定结论，不是"静态不可判"的证明**——不能排除某种未纳入原子集（如跨类联合谓词、以地址为键的谓词）的字节规则存在。根因观察：99 个 MI 类（66+33）**全部**存在 path>1 的 ambiguous 基类（66/66、33/33），教科书语义在本原子集上不可区分。**作废**本轮中途假设「bit2 <=> BCA 有重复 pTD」（33/33 命中但 attr=1 里 58 个也命中，R3c REFUTED）。

**⑦ R241 待办①（9 个非连续块）成因闭合.** 9 个类（AircraftClass / AnimClass / CStreamClass / DriveLocomotionClass / FactoryClass / HouseClass / VoxelAnimClass / `?$CComObject@VCDownloadEventSink@@@ATL@@` / `?$CComObject@VCNetUtilEventSink@@@ATL@@`）的严格判据（块槽位集合 ≠ 前 |B| 个槽位）在本轮独立复现，名单与 R241 逐元素相同。成因：**2615 个 BCA 槽里只有 1002 个由本类块拥有，1613 个由他类块拥有**（F7e）；9 个例外里"落在块外"的 54 条记录**没有一条由本类块拥有**（F7c self=0/1613），其中 731 个槽的宿主是本类的祖先类、882 个槽的宿主是非祖先类（F7d）。即：9 个例外的成因是 COMDAT 把祖先/无关类的记录折进了别的单元，被本类的非连续 BCA 槽引用，**不是 RTTI 损坏**；跨家族执行员 E1 独立给出一致数字（54 条 / 40 祖先 / 0 后代 / 14 跨家族）。

**⑧ bit3（0x8）4 条孤例定体.** 带 bit3 的记录恰 4 条（attributes 值 9 = bit3|bit1），其 `numContainedBases` **全为 0**（4/4）：0x7fa9d0(INoticeSink, mdisp=21784, 3 类引用) / 0x7ff640(`?$VectorClass@H@@`, mdisp=0) / 0x8005a0(StageClass, mdisp=36) / 0x808130(INoticeSource, mdisp=0)。量太少，本轮只登记字节事实，不给语义结论。

**子代理.** #R242-E1（hy4 免费，exec）独立复现 BCD/CHD 全部普查、9 例外名单逐元素相同、并独立给出 54 条 stray 的宿主分类；#R242-E2（hy4 免费，exec）独立穷举 143574 个判别式，确认 bit2 NOT FOUND；#R242-A1（deepseek 只读，audit）跨家族复核 A1..A12。三卡并发峰值 3 <= MAX_SUBAGENTS=3。

**落盘.** R14_COMMON §2.288 CR 保持 **1081**；GOAL §1339 CR 保持 **337**；LEAD_LOCK 新增 **QZBE** 段 CR 保持 **137**；STATUS_BOARD 第 242 轮 CR 保持 **0**（开局 280 行 >= 260，先归档最早 2 段至 BOARD_ARCHIVE，归档 CR 保持 **2952**）。
