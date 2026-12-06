# -*- coding: utf-8 -*-
"""R209-s10 落盘 3/4：LEAD_LOCK 新增 QZP 段（CR 保持 137）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/LEAD_LOCK'
BAK=ROOT+'/R17_LEAD_BASELINE/LEAD_LOCK.before_r209s10_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
═════════════════════════════════════════════════════════════════════════════
QZP · R209（2026-11-29）· 容器 vtable 三模板 409 张（每表恒 7 槽 + 32 B 步长）+ 七槽语义全解 + 73 B 析构族 388 实例与 slot0 多对一 + 🔴 QZO14④ 定性订正
═════════════════════════════════════════════════════════════════════════════

**QZP1. 三模板与七槽恒定.** 容器模板 vtable **409** 张：VectorClass **200** / DynamicVectorClass **195** / TypeList **14**，与 RTTI numBase 1/2/3 一一对应（分布零错位）。每张表从 vfptr 起的连续 `.text` 槽数 **恒为 7**（`{7:409}`，**零例外**），与模板、元素类型、numBase 均无关。

**QZP2. 七槽语义（基准 0x7eac28 = VectorClass of InfantryTypeClass*）.** slot0 = 标量删除析构器 **24 条 / 73 B / 单 `ret 4`**：`mov [esi],基类表` → `[esi+4]` 非空且 `byte[esi+0xd]` 非 0 才 `call 0x7c8b3d` → 清 `[+4]=0`/`[+0xd]=0`/`[+8]=0` → `test byte[esp+8],1` 为真再 `call 0x7c8b3d`。slot1 = 逐元素相等比较 **26 条 / 54 B / `ret 4`**（先比 `[+8]` Count，再按 `[+4]` 基址逐 dword）。slot2 = 带容量复制重建 **28 条 / 69 B / `ret 8`**（清 `byte[+0xc]`；arg2==0 时 `lea eax,[ebp*4]` + `call 0x7c8e17`；成功置 `byte[+0xc]=1`，失败 `xor al,al`）。slot3 = 清 Items **18 条 / 39 B / 裸 `c3`**。slot4 = **7 条 / 14 B / `ret 4`**（只碰 `+0xc`）。slot5 = **5 条 / 12 B / `ret 4`**。slot6 = `operator[]` **4 条 / 13 B / `ret 4`**（`mov eax,[ecx+4]` + `mov eax,[eax+ecx*4]`，**零边界检查**）。

**QZP3. 🔴 指纹跨元素类型全等.** 以（指令数, 跨度, ret 立即数）为指纹，`0x7e4db8`(VectorClass **of int**) 与 `0x7eac28`/`0x7eac48`/`0x7eac68`(三 VectorClass of PAV*TypeClass*) **逐槽全等** = `(24,73,'4')(26,54,'4')(28,69,'8')(18,39,'')(7,14,'4')(5,12,'4')(4,13,'4')`；`0x7e4dd8`(TypeList of int) 不同 ⇒ VectorClass 为同一模板 4 次实例化，TypeList 是另一套骨架。

**QZP4. 32 B 步长.** 九张 PaV*TypeClass 系容器表 `0x7eabc8→0x7eabe8→0x7eac08→0x7eac28→0x7eac48→0x7eac68→0x7eac88→0x7eaca8→0x7eacc8` 相邻间距 **8/8 段全 32 B**（反控：无 16 B 段）。32 B = **COL 4 B（vnptr）+ 7 × 4 B** 恰好相合 ⇒ COL 紧贴 vfptr 前 4 字节、中间无填充。

**QZP5. 73 B 族 = 388 实例.** 抹 `mov` 的 `.rdata`/`.data` 立即数与 `call` rel32 后，slot0 的 24 条模板在全 `.text` 命中 **388** 次；**每一个成员都是某张 vtable 的 vfptr+0 槽**。归属：**385** 属 409 张容器表，**3** 属非容器表 `0x7e18fc`(LogicClass, 11 槽) / `0x7e5c54`(CounterClass, 7 槽) / `0x7e6060`(LayerClass, 10 槽)。

**QZP6. 409→385 的多对一成因.** 409 张容器表只对应 **385** 个不同 slot0 ⇒ **24 张表与他表共用 slot0**。该 24 张（**10 VectorClass + 14 DynamicVectorClass**）的元素类型全部带**非平凡析构**（`DistributionObject<PAVCellClass*>`、`SubzoneTrackingStruct`、`HashObject<IUSubzoneConnection*>` 等），其 slot0 体为 **29～58 条**、含逐元素析构循环，73 B 模板不匹配 ⇒ **家族成员数由元素析构平凡性决定，不是模板本身**。

**QZP7. 释放/分配底层.** `0x7c8b3d` = **operator delete 包装**（`push [esp+4]` / `call 0x7c93e8` / `pop ecx` / `ret`），rel32 引用 **4499**；`0x7c8e17` = **operator new 包装**（`push 1` / `push [esp+8]` / `call 0x7c9442` / `pop ecx` / `pop ecx` / `ret`），引用 **2832**。`0x7c9442` 仅 **2** 处引用（`0x7c8e1d` 与自身尾跳 `0x7c943a`）⇒ 几乎只服务该 new 包装。

**QZP8. 立即数引用面.** `0x7e4db8` **101** / `0x7e4dd8` **215** / `0x7eabc8` 10 / `0x7eabe8` 17 / `0x7eac08` 21 / `0x7eac28` 20 / `0x7eac48` 21 / `0x7eac68` 15 / `0x7eac88` 2 / `0x7eaca8` 1 / `0x7eacc8` 1；六张表的 **COL 值（0x803108/0x803138/0x8031a0/0x803168/0x8031d8/0x803210）在 `.text` 引用数全为 0** ⇒ 代码只装 vfptr，COL 仅经 vfptr-4 关系被引用。

**QZP9. 🔴 QZO14④ 定性订正（本轮最重订正）.** QZO14④ 原文称「`0x7e4db8` vs `0x7e4dd8` 两张 `?AVSideClass@@` 系表（215 / 101 处 imm 引用）」。实测 TD+8 原始 C 串为 `. ?AV?$VectorClass@H@@` 与 `. ?AV?$TypeList@H@@` —— **二者是 int 元素模板实例，与 SideClass 无关**；215/101 是二者的 imm32 引用数（正确）。真正的 `.?AVSideClass@@` 表是 **4 张** `0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94`（numBase 全部 **10**，QZN8 原文正确、本轮复验成立）。QZO14④ 作废，替换为本轮的模板族全解。台账「`[esi+0x98]=0x7e4dd8`（TypeList<int>）」原文**正确**，不受影响。

**QZP10. 三处口径订正（审计 #644 提出、主会话独立复算全部成立）.** **C1** 严格 `. ?AV` 口径 = **1216 槽 / 1212 distinct COL**；1218 是放宽到 `. ?A` 所致，多出的 `0x7eb730`/`0x7eb738` 其 TD 为 `. ?AUINIEntry@INIClass@@`/`. ?AUINISection@INIClass@@`（结构体无虚函数，且其后紧跟 `.rdata` 数据而非 `.text` 槽，**不是 vtable**）；`0x800040`(DropPodLocomotionClass) 一个 COL 被 **5** 个槽引用（`0x7e8278`/`0x877000`/`0x877010`/`0x87b17c`/`0x87b18c`）故槽数 > COL 数。**C2** 子串判据假 **417** 并出现 **8** 个「4 槽例外」，全是 `. ?AV?$VectorCursor@...` 包装类（模板名嵌在**参数**里，如 `0x7ea644`、`0x7f71cc`），正解须**前缀**锚定 `. ?AV?$Template@`。**C3** 8 字节序言 `56 8B F1 8B 46 04 C7 06` 锚点假 **396**（多 8：`0x4e0d80`/`0x4e0e20`/`0x510400`/`0x5104a0`/`0x6f2680`/`0x6f2720`/`0x763ff0`/`0x764050`，均为 **29～58 条**含派生递减删除序列的更大析构体），**388 是精确形状数**。另：**`dword[TD]` 实测为 `0x7f9594`（type_info 共享 vftable，非 0）**，故 TD 判据**不可**附加 `dword[TD]==0`，加了任何口径都归零。

**QZP11. 判据与跨家族.** `_r209/m68_suite.py` **67 断言 0 FAIL**（S1 13 / S2 7 / S3 6 / S4 6 / S5 8 / S6 2 / S7 10 / S8 3 / S9 2，含 **19 条反控**）。审计 **#644**（deepseek / 25 回合 / 10.10 分 / 无 OVERTIME）7 项 TRUE **6** / PARTIAL **1**（A1 口径）/ FALSE **0** / CANNOT-VERIFY **0**，3 条订正全部由主会话独立复算并采纳（即 C1/C2/C3）。执行员 **#643**（hy4 / 61 回合 / 10.05 分 / **OVERTIME**）**status=failed / error_max_turns**，仅落 `_r209/exec_s10.py` 未产出结论 ⇒ 本轮执行面证据全部由主会话亲自取得，如实记录。

**QZP12. 资源纪律.** 全程未对整段 `.text` 开 `md.detail=True`；全段计数改用**纯字节 rel32 / imm32 单遍扫描**（4.06 MB 一次遍历，比 capstone 逐字节重同步快两个数量级），仅命中地址单独 `count=1` 反汇编定体；`.rdata`/`.data` COL 扫描为 4 字节对齐单遍。一次慢速全段扫描按**精确 PID** 终止（未用 `pkill`），收口前确认无孤儿进程。`gamemd.exe` sha256 前缀 `73201cc0…3476`。

**QZP13. 落盘.** R14_COMMON **§2.247** CR 保持 **1081**（2131177→2139257 B）；GOAL **§1297** CR 保持 **337**（5582528→5586919 B）；本段 **QZP** CR 保持 **137**；STATUS_BOARD 第 209 轮 CR 保持 **0**（开局 256 行 < 260 不触发归档，ARCH CR 保持 **2952**）。

**QZP14. 未取得.** ① 24 张「共用 slot0」表的 slot0 究竟指向**哪一个**被共用成员（10 VC + 14 DVC 的分组表未逐表归属）；② `0x7e4dd8`(TypeList of int) 与 `0x7eac08`(TypeList of PBVInfantryTypeClass*) 七槽指纹差异的逐槽语义（TypeList 的 slot0 是否也为 73 B 族成员或另有骨架）；③ 425 个容器名子串表（含 8 个 VectorCursor）与 409 张真容器表的**逐表差异表**未全列；④ `0x7c93e8`(delete 真实体) 与 `0x7c9442`(new 真实体) 的堆管理分支（free-list / 大小分档）未解。
"""
d=open(F,'rb').read(); old_cr=d.count(b'\r')
assert old_cr==137,'CR %d'%old_cr
assert b'QZP \xc2\xb7' not in d
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('old',len(d),'new',len(rb),'CR',rb.count(b'\r'))
assert rb.count(b'\r')==137 and rb.startswith(d) and rb.endswith(sec)
print('READBACK OK sha',hashlib.sha256(rb).hexdigest()[:16])
