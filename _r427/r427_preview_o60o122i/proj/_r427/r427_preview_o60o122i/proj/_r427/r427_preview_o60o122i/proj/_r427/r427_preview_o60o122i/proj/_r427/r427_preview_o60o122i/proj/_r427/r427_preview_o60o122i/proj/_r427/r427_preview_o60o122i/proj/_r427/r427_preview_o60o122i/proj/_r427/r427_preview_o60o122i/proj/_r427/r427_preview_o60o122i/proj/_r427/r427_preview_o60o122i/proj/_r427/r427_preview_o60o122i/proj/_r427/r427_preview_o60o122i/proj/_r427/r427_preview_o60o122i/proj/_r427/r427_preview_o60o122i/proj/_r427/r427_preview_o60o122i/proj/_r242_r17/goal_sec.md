
## §1339 R242（2026-11-30）· 目标三（gamemd.exe 静态本体）：VC6 RTTIBaseClassDescriptor 后两个 dword（vdisp / attributes）普查 + BCD_AMBIGUOUS 定律 2615/2615 + CHD bit2 静态不可判 + 9 个非连续块成因闭合

**一句话.** R238~R241 一直只读记录的 4 个 dword，本轮把记录还原成完整的 VC6 RTTIBaseClassDescriptor（6 dword），并首次给出两个从未读过的字段的普查与一条零违例定律。

### 一、新字段普查（全部实测）
| 字段 | 偏移 | 实测 |
|---|---|---|
| vdisp | +0x10 | 恒 0，1002/1002 |
| attributes | +0x14 | {0:991, 2:7, 9:4}，合计 1002 |

记录布局定为 `[pTD +0][numContainedBases +4][mdisp +8][pdisp +0xc][vdisp +0x10][attributes +0x14]`。

### 二、BCD_AMBIGUOUS 定律（bit1 = 0x2，描述性等价而非因果）
对全部 2615 个 (记录, 引用类) 对：`attributes & 0x2` 成立 **<=>** 该类 BCA 里同一 pTypeDescriptor 出现在 >=2 个不同 mdisp 上。**2615/2615 一致，违例 0**。
7 条带 bit1 的记录 pTD 全是 `.?AUIUnknown@@`，mdisp ∈ {0,4,24,36,40,44,1728}；8 条 UUnknown 记录中唯一例外是 0x7fa9e8（mdisp=0，98 个引用类各列一次，故不 ambiguous）。
attributes 跨引用类恒定 1002/1002 ⇒ 记录级 COMDAT 折叠；反控：元组降到 5 dword 时不同元组由 1002 掉到 999（3 组碰撞逐条已列）。**界限（审计 A3e）**：两端都是记录级量，定律等价于「这 7 条记录带 bit1」，不含因果。

### 三、CHD_MULTINHERITANCE 定律（bit0 = 0x1）
CHD attributes 值域 {0,1,5}。**bit0 <=> 该类存在 mdisp != 0 的 BCA 记录**：值 0 的 855 类全为 0 条（0/855 反例），值 1 的 66 类与值 5 的 33 类全部 >=1 条（66/66、33/33）。

### 四、无虚继承（否定结论）
`pdisp == 0xffffffff` 1002/1002，`mdisp` 从不为 0xffffffff ⇒ 零虚基类 ⇒ CHD bit1（CHD_VIRTUALINHERITANCE）恒不置位，观测集 {0,1,5} 是理论值域 {0,1,4,5} 的真子集。排除「attributes==5 表示虚继承」的猜测。

### 五、CHD bit2（0x4）有界搜索否定结论（非证明）
33 个类带 bit2。主会话穷举 11 特征 × 6 比较符 × 取自全部 954 类的常数 = **534** 个原子，命中 0，最优只有 72/99；对覆盖全部 33 的 108 个原子做两两合取 **5778 对（跨特征 5133 + 同特征 645）命中 0**，三重合取 204156 组命中 0。E2 用另一套特征独立 NOT FOUND。
**边界（审计 A7f）**：有界搜索的否定，不是「静态不可判」的证明；不能排除未纳入原子集的规则（跨类联合谓词、地址键谓词）。作废中途假设「bit2 <=> BCA 有重复 pTD」（33/33 命中但 attr=1 里 58 个也命中）。

### 六、R241 待办①闭合：9 个非连续块的成因
严格判据（块槽位集合 ≠ 前 |B| 个槽位）独立复现出同一 9 个类：AircraftClass / AnimClass / CStreamClass / DriveLocomotionClass / FactoryClass / HouseClass / VoxelAnimClass / `?$CComObject@VCDownloadEventSink@@@ATL@@` / `?$CComObject@VCNetUtilEventSink@@@ATL@@`。
2615 个 BCA 槽 = 1002 本类块拥有 + 1613 他类块拥有。9 个例外的 54 条"块外"记录**无一本类块拥有**（self=0/1613），宿主中 731 槽为祖先类、882 槽为非祖先类 ⇒ 成因是 COMDAT 折叠 + 非连续 BCA 槽引用，**不是 RTTI 损坏**。E1 独立复现（54 条 / 40 祖先 / 0 后代 / 14 跨家族）。

### 七、bit3（0x8）孤例登记
4 条记录带 bit3（attributes=9），`numContainedBases` 全为 0：0x7fa9d0(INoticeSink,mdisp=21784) / 0x7ff640(`?$VectorClass@H@@`) / 0x8005a0(StageClass,mdisp=36) / 0x808130(INoticeSource)。量少，只登记不给语义。

### 八、门禁与落盘
终态 `m16_final.py` 24 项断言 **0 FAIL**；审计后追加 `m17_recheck.py` 三项复算（判别式精确 534、强化形式 2615/2615 零违例、纯口径反控恒 2615/2615 故改用门控口径 16 种子 2433..2452）。R14_COMMON §2.288 CR 1081 / GOAL §1339 CR 337 / LEAD_LOCK **QZBE** CR 137 / STATUS_BOARD 第 242 轮 CR 0。

### 九、下轮待办（业务）
① bit3 的 4 条孤例：查其引用类的 CHD attributes 与 COL mdisp 对齐，判断是否为 ATL/WOL 事件汇类的特有标记；
② 用本轮新发现的 `attributes(+0x14)` 字段重跑 R241 的 COMDAT 折叠结论，确认"1002 条 6-dword 两两不同"在加入该字段后是否仍严格成立（本轮 C2 已测 5-dword=999，需补 6-dword 逐对比）；
③ 1613 个异类宿主槽的宿主分布表（按宿主类聚合成表），检验"宿主必是祖先或 COMDAT 同族"这条命题的反例；
④ F23/F35 grade 裁定（单独一卡 + 门禁回归）；⑤ C11 十二个永不 FAIL id 来历核验（先复测现态）。禁止元审计待办。
