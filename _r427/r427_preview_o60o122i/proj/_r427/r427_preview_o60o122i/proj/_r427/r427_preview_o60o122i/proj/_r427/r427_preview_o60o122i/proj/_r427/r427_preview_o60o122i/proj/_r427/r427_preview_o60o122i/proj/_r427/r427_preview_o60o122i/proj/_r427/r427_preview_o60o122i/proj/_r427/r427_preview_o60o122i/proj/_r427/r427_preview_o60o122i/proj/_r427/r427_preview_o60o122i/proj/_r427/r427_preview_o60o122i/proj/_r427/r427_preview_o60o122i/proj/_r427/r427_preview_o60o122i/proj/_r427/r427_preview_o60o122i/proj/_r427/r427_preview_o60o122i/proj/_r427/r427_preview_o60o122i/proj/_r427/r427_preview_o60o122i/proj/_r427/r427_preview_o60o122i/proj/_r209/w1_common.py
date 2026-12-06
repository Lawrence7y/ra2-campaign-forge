# -*- coding: utf-8 -*-
"""R209-s10 落盘 1/4：R14_COMMON 新增 §2.247（CR 保持 1081）"""
import os,hashlib,sys,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
BAK=ROOT+'/R17_LEAD_BASELINE/R14_COMMON.md.before_r209s10_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """## 2.247 · R209 第十段（2026-11-29）· TypeList/VectorClass/DynamicVectorClass 三模板 409 张容器 vtable 全解（每表恒 7 槽，32 B 步长紧凑排布）+ 73 B 标量删除析构器族 388 实例与 409 张表 slot0 的多对一关系 + 三处口径订正（1216/1212 严格口径、子串判据假 417、8 字节锚假 396）

**A1. 七槽骨架与三模板。** 容器模板 vtable 共 **409** 张（VectorClass **200** / DynamicVectorClass **195** / TypeList **14**，与 RTTI numBase 1/2/3 一一对应，``by_numBase`` 分布 200/195/14 零错位）。每张表的连续 `.text` 槽数 **恒为 7**（`{7: 409}`，**零例外**），与模板、元素类型、numBase 均无关 ⇒ 七槽是容器骨架而非特化产物。

**A2. 七槽语义（以 0x7eac28 = VectorClass of InfantryTypeClass* 为基准，逐槽实测）。**
slot0 = **标量删除析构器** 24 条 / 73 B / 单 `ret 4`：先把自身 vfptr 写回基类表，再在 `[esi+4]` 非空 **且** `byte[esi+0xd]` 非 0 时调 `0x7c8b3d` 释放，然后清 `[esi+4]`=0 / `byte[esi+0xd]`=0 / `[esi+8]`=0，末尾 `test byte[esp+8],1` 为真才二次调 `0x7c8b3d`（this 释放）。
slot1 = **逐元素相等比较** 26 条 / 54 B / `ret 4`：先比 `[ecx+8]` 与 `[edi+8]`（Count），不等立即 `jne` 出；相等则按 `[ecx+4]`/`[edi+4]` 基址逐 dword 比较，全等返回 `al=1`。
slot2 = **带容量参数的复制/重建** 28 条 / 69 B / `ret 8`：清 `byte[esi+0xc]`，arg2 为 0 时 `lea eax,[ebp*4]` + 调 `0x7c8e17` 新分配，成功置 `byte[esi+0xc]=1`，失败 `xor al,al` 返回 0。
slot3 = **清 Items** 18 条 / 39 B / 裸 `c3`：`Items` 非空且 `byte[+0xd]` 非 0 才调 `0x7c8b3d`，随后清 `[+4]`/`[+0xd]`/`[+8]`。
slot4 = **清 +0xc 守卫并写 +0x10** 7 条 / 14 B / `ret 4`（只触碰 `+0xc`）。slot5 = **5 条 / 12 B / `ret 4`**。slot6 = **`operator[]`** 4 条 / 13 B / `ret 4`：`mov eax,[ecx+4]` + `mov eax,[eax+ecx*4]`，纯下标取值、零边界检查。

**A3. 🔴 七槽指纹跨元素类型完全相同。** 以（指令条数, 跨度, ret 立即数）三元组为指纹，`0x7e4db8`（VectorClass **of int**）与 `0x7eac28`/`0x7eac48`/`0x7eac68`（三个 VectorClass of PAV*TypeClass*）**逐槽全等**：
`(24,73,4) (26,54,4) (28,69,8) (18,39,'') (7,14,4) (5,12,4) (4,13,4)`。
而 `0x7e4dd8`（TypeList of int）指纹与之不同 ⇒ TypeList 与 VectorClass 是两套骨架，VectorClass 内部则是同一份源码模板的 4 次实例化。

**A4. 32 B 步长紧凑排布。** 九张 PaV*TypeClass 系容器表在 `.rdata` 中按 **32 B** 连续排列：`0x7eabc8→0x7eabe8→0x7eac08→0x7eac28→0x7eac48→0x7eac68→0x7eac88→0x7eaca8→0x7eacc8`，**8/8 段全部 32 B**（反控：无一段为 16 B）。32 B = **COL 4 B（vnptr） + 7 槽 × 4 B** 恰好相合 ⇒ 每张容器表的 COL 就紧贴其 vfptr 之前 4 字节，中间无填充。全 417 个「容器名」表中 279/416 相邻对为 32 B（其余多为跨组跳跃），说明这是编译器对同模板族的紧凑发射策略。

**A5. 73 B 标量删除析构器族 = 388 实例。** 抹去 `mov` 的 `.rdata`/`.data` 立即数与 `call` rel32 后，slot0 的 24 条模板在全 `.text` 命中 **388** 次，**每一个成员都是某张 vtable 的 slot0**（`FAM ⊆ {全部 vfptr+0}` 且恰 388 个）。归属：**385** 个属 409 张容器表，另 **3** 个属非容器表 `0x7e18fc`(LogicClass, 11 槽) / `0x7e5c54`(CounterClass, 7 槽) / `0x7e6060`(LayerClass, 10 槽)。409 张容器表只映射到 385 个不同 slot0 ⇒ **24 张表与他表共用 slot0**，且这 24 张（10 VectorClass + 14 DynamicVectorClass）的 slot0 全部是**元素类型带非平凡析构**的容器（`DistributionObject<PAVCellClass*>` / `SubzoneTrackingStruct` / `HashObject<...>` 等），其体为 29～58 条、含逐元素析构循环 ⇒ **家族成员数由元素析构是否平凡决定，不是模板本身**。

**A6. 释放/分配底层。** `0x7c8b3d` = **operator delete 包装**（`push [esp+4]` / `call 0x7c93e8` / `pop ecx` / `ret`），全 `.text` rel32 引用 **4499** 处；`0x7c8e17` = **operator new 包装**（`push 1` / `push [esp+8]` / `call 0x7c9442` / `pop ecx` / `pop ecx` / `ret`），引用 **2832** 处。二者底层分别是 `0x7c93e8`（172 处引用）与 `0x7c9442`（仅 **2** 处：`0x7c8e1d` 与其自身尾跳 `0x7c943a`，即 `0x7c9442` 几乎只服务这一个 new 包装）。

**A7. 立即数引用面。** 全 `.text` 中 vfptr 立即数出现次数：`0x7e4db8` **101**、`0x7e4dd8` **215**、`0x7eabc8` **10**、`0x7eabe8` **17**、`0x7eac08` **21**、`0x7eac28` **20**、`0x7eac48` **21**、`0x7eac68` **15**、`0x7eac88` **2**、`0x7eaca8` **1**、`0x7eacc8` **1**；而六张表的 **COL 值（0x803108/0x803138/0x8031a0/0x803168/0x8031d8/0x803210）在 `.text` 中引用数全为 0** ⇒ COL 只被 vfptr-4 处的 `[-4]` 关系引用，代码里一律装 vfptr 本身。

**A8. 🔴 口径订正三条（跨家族审计 #644 提出，主会话独立复算全部成立）。**
**C1（COL 槽计数）**：严格 `. ?AV` 前缀口径 = **1216 槽 / 1212 distinct COL**；此前 1218 是放宽到 `. ?A` 前缀才成立，多出的两个槽是 `0x7eb730`/`0x7eb738`，其 TD 为 `.?AUINIEntry@INIClass@@`/`.?AUINISection@INIClass@@` —— **结构体（. ?AU）无虚函数**，且这两个地址之后紧跟的是 `.rdata` 数据而非 `.text` 槽，**不是 vtable**。另 `0x800040`(DropPodLocomotionClass) 一个 COL 被 **5** 个槽引用（`0x7e8278`/`0x877000`/`0x877010`/`0x87b17c`/`0x87b18c`），故槽数 1216 > COL 数 1212。
**C2（子串判据假 417）**：若用「名字里含 ?$TypeList@ / ?$VectorClass@ / ?$DynamicVectorClass@」做子串匹配会得到 **417** 张，并出现 **8** 个「4 槽例外」——它们全是 `.?AV?$VectorCursor@...` 包装类（顶层名 VectorCursor，模板名嵌在**参数**里），如 `0x7ea644`（VectorCursor of GraphicMenuItem*）、`0x7f71cc`（VectorCursor of TRect<int>）。正解必须用 **前缀** 锚定 `.?AV?$Template@`。
**C3（8 字节锚假 396）**：若只用 8 字节序言 `56 8B F1 8B 46 04 C7 06` 做锚点会得到 **396**，比 388 **多 8**：`0x4e0d80`/`0x4e0e20`/`0x510400`/`0x5104a0`/`0x6f2680`/`0x6f2720`/`0x763ff0`/`0x764050` —— 它们是**更大的派生析构体**（29～58 条，含派生体递减删除序列），序言相同但 73 B 模板不匹配。388 是精确形状数。

**A9. 台账一致性核对（不改动既有结论）。** 既有台账记录 `[esi+0x98]=0x7e4dd8`（TypeList<int>）与 `0x6a4550` 装 4 张 `.?AVSideClass@@` 表（`0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94`，numBase 10）**本轮逐条复验成立**：四表名字全等且 `numBase` 均 10，`0x7e4dd8` 名确为 `.?AV?$TypeList@H@@`。本节据此确认 `0x7e4db8`/`0x7e4dd8` **不是** SideClass 系表，先前把二者与 SideClass 关联的表述一律作废。

**A10. 判据与跨家族。** `_r209/m68_suite.py` **67 断言 0 FAIL**（S1 13 / S2 7 / S3 6 / S4 6 / S5 8 / S6 2 / S7 10 / S8 3 / S9 2，含 **19 条反控**，全部正控真值成立、反控错值不成立）。跨家族审计 **#644**（deepseek，25 回合 / 10.10 分，无 OVERTIME）7 项：TRUE **6** / PARTIAL **1**（A1 口径）/ FALSE **0** / CANNOT-VERIFY **0**；其 3 条订正（C1/C2/C3）**全部由主会话独立复算并采纳**。执行员 **#643**（hy4，61 回合 / 10.05 分 / **OVERTIME**）**status=failed / error_max_turns**，仅落脚本 `_r209/exec_s10.py` 未产出结论 —— 本轮执行面证据全部由主会话亲自取得，如实记录。

**A11. 口径与资源纪律。** 全程未对整段 `.text` 开 `md.detail=True`；全段计数改用 **纯字节 rel32 / imm32 扫描**（一次遍历 4.06 MB，比 capstone 逐字节重同步快两个数量级），仅对命中地址单独 `count=1` 反汇编定体；`.rdata`/`.data` 的 COL 扫描为 4 字节对齐单遍。收口前已确认无孤儿进程（一次慢速全段扫描按**精确 PID** 终止，未用 `pkill`）。`gamemd.exe` sha256 前缀 `73201cc0…3476`。
"""
d=open(F,'rb').read()
old_sha=hashlib.sha256(d).hexdigest(); old_cr=d.count(b'\r')
assert old_cr==1081, 'CR mismatch %d'%old_cr
assert b'## 2.246 ' in d and b'## 2.247 ' not in d
sec=SEC.encode('utf-8')
assert b'\r' not in sec, 'section must be LF-only'
assert not d.endswith(b'\n\n')
new=d+sec
with open(BAK,'xb') as f: f.write(d)
assert hashlib.sha256(open(BAK,'rb').read()).hexdigest()==old_sha
open(F,'wb').write(new)
rb=open(F,'rb').read()
print('old_sha',old_sha[:16],'old_bytes',len(d))
print('new_sha',hashlib.sha256(rb).hexdigest()[:16],'new_bytes',len(rb))
print('CR',rb.count(b'\r'),'LF',rb.count(b'\n'))
print('bak',BAK)
assert rb.count(b'\r')==1081
assert rb.startswith(d) and rb.endswith(sec)
print('READBACK OK')
