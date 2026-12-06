
## §1333 R236 · 目标三（gamemd.exe 静态本体）对象模型收口：1214 COL / 260 未登记虚表槽 / mdisp=绝对偏移

**本轮对目标三的推进.** R234 给出「存储桶」、R235 给出「表尾与坏槽」，本轮把**虚表宇宙与 COL 宇宙一次钉死**，并给出可从 RTTI 静态复原的**多重继承对象布局**。

**目标三新增可交付物.**
1. **COL 宇宙 = 1214**，谓词 P（`dword(p)==0` + `td=dword(p+0xc)` 名字以 `.?A` 开头 + CHD 校验）全镜像扫出，两两间隔 ≥0x18 无重叠；`dword(vt-4)==COL` 且 `dword(vt)` 为 `.text` 指针的 vt 也恰好 1214 个、与 COL **双射**。反控（名字读 `td+0`）⇒ 0 条。
2. **符号表层与二进制层的差分被完全解释**：`88 = 94(多 COL 的 TD) − 6(注册虚表恰为最低 COL)`；`symbols.json` 的 `col_va` 恒为 TD 内**最低**那条 COL（954/954），`dword(vtable_va-4)` 才是该虚表自己的 COL。⇒ 任何 COL 反推必须用 `dword(vt-4)`。
3. **260 个未登记虚表槽**：1214−954，平均 runlen 3.23（已登记 13.84），260/260 有 `.text` 字面量引用，槽指向 840/840 为真实指令起点，其中 88 个是各 TD 的最低 COL 槽。
4. **mdisp 语义定体**：5302 条 BCD 的 PMD 全为 `(pdisp=-1, vdisp=0)` ⇒ 无虚基类 ⇒ `where.mdisp` 是**绝对对象偏移**（不需谱系累加）。1214/1214 的 COL mdisp 在自身谱系内可解；mdisp=0 的 954 条其 offset-0 最派生项就是自己（954/954）；(COL, offset) 最派生唯一 0 例外。**object model 定式**：COL(mdisp=K) ⇔ 对象偏移 K 处的基类子对象；K=0 主链（最深 11 级 MouseClass→…→IUnknown），K≠0 为次要接口。
5. **260 个次要虚表按接口分区合计 260**：IPersist 系外的 `IRTTITypeInfo` 78@+4、`INoticeSink` 78@+8、`INoticeSource` 78@+12、`ILocomotion` 12@+4、`IPiggyback` 6@+24、`ILinkStream` 1@+4、`IHouse` 1@+36、`IPublicHouse` 1@+40、`IConnectionPointContainer` 1@+44、`IFlyControl` 1@+1728、`INoticeSink` 3@+21784。
6. **this-adjustor thunk 字节实证**：101 个虚表 slot-0 **目标**是 `83/81 6c 24 04 imm`（`sub dword ptr [esp+4], imm`），imm 101/101 等于该虚表自己的 COL mdisp；954 个 mdisp=0 的主虚表 0/954 出现该形态；与控制流无虚基类的 PMD 事实互锁。
7. **两个坏槽定案**：`0x4d82b0` = 真函数入口（3 处 E8，dword 表 11 项不含它）；`0x4155f0` = UNKNOWN 偏真入口（0 E8、全镜像 1 个 dword 即自身槽、前置 4×90 与指针表尾）。

**对目标一/二的溢出效应.** 「C 桶 1456」的 81.3%（1184/1456）被证明是**栈帧槽偏移**而非对象偏移，因此 C 桶不再构成 mdisp 语义的反例；R235 遗留的 ①（坏槽结构）已闭合 ②（88 个 col_va 重钉）语义已定；R235 待办 ④（262 张表尾）在本轮 universe 下可换算为「260 个次要接口虚表 + 12 个 mdisp 0 的次要槽」。

**下轮目标三优先.** ① 把 260 个次要虚表逐槽接入「对象布局 = 主链 + 接口子对象」的偏移图（`offset → 接口名 → 该接口 vtable 的槽数`），并检查 `offset + 接口 vtable 覆盖的字节` 是否与主链最后一个成员的 sizeof 对齐；② 用 `ncont==0` 的接口（INoticeSink/INoticeSource）反推各主链类的**接口子对象拼接顺序**，与 ①② 的 COM 注册链（动态项）交叉；③ 12 个 Locomotion 类双接口（ILocomotion@+4 / IPiggyback@+24）的偏移序与 R234 的 Aeq 46 条对齐；④ 210 个 mdisp=8/12 的单槽接口虚表（`ret 4` / `xor al,al;ret 8`）的调用点是否只用 vtable+0；⑤ 次优先门禁：C11 十二个永不 FAIL id 来历核验（先复测现态）；⑥ 次优先台账：F23/F35 grade 裁定。
