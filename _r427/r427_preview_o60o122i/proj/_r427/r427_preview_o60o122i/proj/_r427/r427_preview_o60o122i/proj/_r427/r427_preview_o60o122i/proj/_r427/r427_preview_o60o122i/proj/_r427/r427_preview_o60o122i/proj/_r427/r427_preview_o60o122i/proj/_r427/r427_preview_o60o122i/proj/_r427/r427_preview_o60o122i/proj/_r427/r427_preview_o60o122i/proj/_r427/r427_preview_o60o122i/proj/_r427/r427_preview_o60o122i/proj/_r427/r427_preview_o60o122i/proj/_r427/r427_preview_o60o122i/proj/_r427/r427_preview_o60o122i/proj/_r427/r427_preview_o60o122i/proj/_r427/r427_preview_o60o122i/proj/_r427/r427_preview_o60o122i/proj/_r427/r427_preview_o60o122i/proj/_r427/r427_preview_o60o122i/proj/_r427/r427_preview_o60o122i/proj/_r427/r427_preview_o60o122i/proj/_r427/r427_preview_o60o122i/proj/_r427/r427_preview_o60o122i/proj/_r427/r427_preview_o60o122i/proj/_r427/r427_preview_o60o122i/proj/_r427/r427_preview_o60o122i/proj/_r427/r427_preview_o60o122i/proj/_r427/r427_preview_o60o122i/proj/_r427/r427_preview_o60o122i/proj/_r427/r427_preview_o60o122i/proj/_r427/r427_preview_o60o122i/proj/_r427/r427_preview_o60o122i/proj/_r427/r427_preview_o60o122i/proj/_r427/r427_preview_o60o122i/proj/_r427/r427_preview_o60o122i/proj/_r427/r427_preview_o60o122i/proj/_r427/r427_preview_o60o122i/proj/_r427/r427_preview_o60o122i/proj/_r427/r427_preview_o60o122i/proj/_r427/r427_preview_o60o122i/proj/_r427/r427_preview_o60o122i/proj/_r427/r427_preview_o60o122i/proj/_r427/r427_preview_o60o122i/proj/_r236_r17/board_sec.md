
## 🟢 R17 第 236 轮（2026-11-30）· gamemd.exe RTTI 对象模型定体：1214 COL / 260 未登记虚表槽 / mdisp = 绝对对象偏移

**主攻（第一优先 · 静态本体）.** 全镜像 COL 普查 → 与 symbols.json 逐层对账 → mdisp 语义定体 → this-adjustor thunk 字节实证，四件互锁、数字全部本轮实测（`_r236_r17/m/m1..m19`）。

**① COL 宇宙 = 1214（`m5`/`m8`）.** 谓词 `dword(p)==0` + `td=dword(p+0xc)` 名以 `.?A` 开头 + CHD 校验，`.rdata/.data` 全段 4 字节步进扫出 **1214** 条；两两间隔 **≥0x18**（重叠对 0）；`dword(vt-4)==COL && dword(vt)∈.text` 的虚表也是 **1214** 个，与 COL **双射**；指向 **954** 个 TD，COL-per-TD `{1:860, 2:10, 3:6, 4:76, 5:1, 7:1}` ⇒ **94 个 TD 有多 COL**。反控：名字改读 `td+0` ⇒ **0** 条。

**② 「88」的成因定案（`m1`/`m9`/`m12`）.** `symbols.json` 的 `col_va` **954/954 恒为 TD 内地址最低的那条 COL**，而 `dword(vtable_va-4)` 才是该虚表自己的 COL。**88 = 94（多 COL 的 TD）− 6（注册虚表恰为最低 COL）**，逐位复算等于实测 88。88/88 的两条 COL 的 `td`/`chd`/`pcd` 全同、只差 mdisp；`dword(vt-4)` 为 TD 内最高者 **82/88**（6 例外全在 12 个 Locomotion 类，注册虚表是中间那条 mdisp=4）。⇒ **COL 反推必须用 `dword(vt-4)`**；R235 审计 S3 方向对，但「88」不是更强的结构事实，只是「col_va 取最低」与「vtable 取最长 run」两套取法的差分。

**③ 260 个未登记虚表槽（`m6`/`m7`）.** `1214 − 954 = 260`。runlen 分布 `{1:159, 5:2, 6:78, 8:6, 9:2, 10:11, 12:1, 15:1}`，平均 **3.23**（已登记 954 槽平均 **13.84**）；260/260 在 `.text` 至少被 1 处 4 字节字面量引用（正控：抽 26 个已登记槽 26/26 也有引用；反控 `refs(0xdeadbeef)=0`）；槽指向 **840/840（100%）** 是 endmap 真实指令起点；**88** 个是各 TD 的最低 COL 槽。mdisp 分布 `{0:12, 4:79, 8:78, 12:78, 24:6, 36:1, 40:1, 44:1, 1728:1, 21784:3}`。

**④ mdisp 语义定体 + 多重继承布局（`m13`/`m17`/`m18`）.** CHD → BCA → BCD（0x18 B：`{pTD, ncont, where{mdisp,pdisp,vdisp}, attr}`）。全镜像 **5302** 条 BCD 的 PMD 实测 `(pdisp, vdisp)==(0xffffffff, 0)` **5302/5302** ⇒ **无虚基类** ⇒ `where.mdisp` 是**绝对**对象偏移（不需谱系累加）。**1214/1214** 条 COL 的 mdisp 在自身谱系内可解（`m17` R1）；mdisp=0 的 954 条其 offset-0「ncont 最大」项 **954/954** 就是自己（`m18` R2）；(COL, offset) 最派生唯一 **0 例外**（R3）。**定式**：`COL(mdisp=K)` ⇔「该类在对象偏移 K 处的基类子对象」；K=0 主链，offset-0 链深 `{1:256,2:455,3:122,4:17,5:50,6:28,7:12,8:6,9:3,10:4,11:1}`，最深 MouseClass 11 级 `MouseClass→ScrollClass→TabClass→SidebarClass→PowerClass→RadarClass→DisplayClass→MapClass→GScreenClass→IGameMap→IUnknown`。

**⑤ 260 个次要虚表按接口分区，合计 260（`m17` R4）.** `IRTTITypeInfo` 78@+4 / `INoticeSink` 78@+8 / `INoticeSource` 78@+12 / `ILocomotion` 12@+4 / `IPiggyback` 6@+24 / `ILinkStream` 1@+4 / `IHouse` 1@+36 / `IPublicHouse` 1@+40 / `IConnectionPointContainer` 1@+44 / `IFlyControl` 1@+1728 / `INoticeSink` 3@+**21784**（MouseClass / TabClass / ScrollClass）。

**⑥ this-adjustor thunk 字节实证（`m11`/`m19`）.** 1214 个虚表里 **101** 个的 slot-0 **目标**是 `83 6c 24 04 xx` 或 `81 6c 24 04 xx xx xx xx`（`sub dword ptr [esp+4], imm`），**imm 101/101 恰等于该虚表自己 COL 的 mdisp**；分布 `{4:91, 24:6, 36:1, 40:1, 44:1, 1728:1}` 与 ⑤ 中 `ncont≥1` 的次要接口逐项吻合。反控：主虚表 **0/954** 出现该形态；imm 与兄弟 COL 重合 **0**；改在虚表自身地址测 **0/1214**（这正是跨家族审计 A7 判 FAIL 的**卡面歧义**，非事实冲突）。

**⑦ 两个坏槽（`_r236_r17/e1/` + 主会话 RULE-D）.** `0x4d82b0` = **真函数入口**：E8 调用点 **3** 处 `0x417782 / 0x51cbb1 / 0x738983`（主会话逐地址复现；正控同区 0x4d7d50 也有 3 处）；分派表 `0x4d8244` 起**恰好 11 项**全 `.text` 且**不含 0x4d82b0**（反控成立），引用它的指令唯一：`0x4d7de0 = ff 24 8d 44 82 4d 00`，dword `0x004d8244` 在 `.text` 出现 **1** 次。`0x4155f0` = **UNKNOWN 偏真入口**：**0** 个 E8、全镜像 dword **1** 次（即自身槽 VA `0x7e2510`）、前 4 字节 `0x4155ec..ef = 90 90 90 90` 且紧邻 5 个 `.text` 指针表尾。**e1 数字订正**：`.text` 最大 90-run 实测 **27048**（e1 报 14925，不可复现），恰好-4 run **873**、滑窗 **102129** 与 e1 相等；其派生「98.55%」作废，主会话实测 873 中前驱为 ret/jmp 者 **834（95.5%）**。

**⑧ C 桶 1456 改述（`m4`）.** `esp` 1176 + `ebp` 8 = **1184（81.3%）是栈基址**，其 disp 是**栈帧槽偏移**而非对象偏移，`mdisp==0` 对它们本就成立 ⇒ C 桶不再是 mdisp 语义的反例；寄存器基址仅 **272**（`MOV_REG` 66 / `MOV_IMM` 3 / `ADDSUB` 1 / `BOUNDARY` 114 / `LIMIT` 88）。

**跨家族.** #778（hy4 执行 / `e1/`）交坏槽 A/B 完整取证（9 断言含正反控全 PASS），A=真入口与主会话 3 处 E8 逐地址一致；#779（deepseek 只读审计 / `audit_ds/`）A1~A6 + R1 + R3 共 **8 条**与主会话独立重算**逐数字相等**（1214 / 重叠 0 / 1214 双射 / 954 TD / 954-vs-88 且 low=88 high=82 / unreg=260 且 unreg_low=88）；**A7 判 FAIL 经复算为卡面歧义**（测点地址不同），**R2 判 FAIL 为真发现**——「slot0 在 .text」对 1214→1218 只有 4 的区分力，4 个例外全为段外值 `0x10000c0`，已采纳。

**判据.** 结论性 `m13`(L1/L4)、`m17`(R1/R3/R4/R5)、`m18`(R2/R2b)、`m19`(A7/A7b/A7c)、`m12`(E1/E1b/E2/E2b/E3/E3b/E5/E5b/F2)、`m5`(X1/X2/X3)、`m6`(Y0/Y2/Y3)、`m8`(重叠 0/最小间隔 0x18) 全 PASS。**自设断言作废并订正 4 条**：`m9` F5/G2（thunk 测点错）、`m14` M1c 与 `m15` P2（链式累加读法错，`pdisp==-1` 已使 mdisp 绝对；`m16` D1 的 AbstractClass 谱系 i=5 `IUnknown where.mdisp=4` 是直接反证）、`m13` L2/L3（期望方向写反，`m17` 按 `i+ncont+1==len` 重钉）、`m6` Y1（「88 全为最高」实为 82/88）。

**防 OOM.** 全程 `detail=False` 单遍（`lib.stream_sites` 1394161 条），逐点 `lib.insn_at`，全段 `.text` 4 字节字面量检索走 `bytes.find` 不建索引；后台脚本带 `timeout`，`pgrep -f _r236_r17` 收口 **0** 残留；子代理并发峰值 **2** ≤ MAX_SUBAGENTS(3)。

**落盘.** R14_COMMON **§2.282** CR 保持 **1081**；GOAL **§1333** CR 保持 **337**；LEAD_LOCK **QZAY** CR 保持 **137**；STATUS_BOARD 第 236 轮 CR 保持 **0**（开局 **275 行 ≥ 260 ⇒ 先归档最早 2 段到 BOARD_ARCHIVE**，归档后 ARCHIVE CR 保持 **2952**）。

**下轮优先（业务）.** ① 260 个次要虚表接入「`offset → 接口 → 槽数`」偏移图，并核验 `offset + 接口 vtable 字节跨度` 与主链末成员 sizeof 的对齐；② 用 `ncont==0` 的 `INoticeSink`/`INoticeSource` 反推各主链类的接口子对象拼接顺序；③ 12 个 Locomotion 双接口（`ILocomotion@+4` / `IPiggyback@+24`）偏移序与 R234 的 Aeq 46 对齐；④ 210 个单槽接口虚表（`ret 4` / `xor al,al;ret 8`）的调用点是否只用 `vtable+0`；⑤ 次优先门禁：C11 十二个永不 FAIL id 来历核验（先复测现态）；⑥ 次优先台账：F23/F35 grade 裁定。禁止元审计待办。
