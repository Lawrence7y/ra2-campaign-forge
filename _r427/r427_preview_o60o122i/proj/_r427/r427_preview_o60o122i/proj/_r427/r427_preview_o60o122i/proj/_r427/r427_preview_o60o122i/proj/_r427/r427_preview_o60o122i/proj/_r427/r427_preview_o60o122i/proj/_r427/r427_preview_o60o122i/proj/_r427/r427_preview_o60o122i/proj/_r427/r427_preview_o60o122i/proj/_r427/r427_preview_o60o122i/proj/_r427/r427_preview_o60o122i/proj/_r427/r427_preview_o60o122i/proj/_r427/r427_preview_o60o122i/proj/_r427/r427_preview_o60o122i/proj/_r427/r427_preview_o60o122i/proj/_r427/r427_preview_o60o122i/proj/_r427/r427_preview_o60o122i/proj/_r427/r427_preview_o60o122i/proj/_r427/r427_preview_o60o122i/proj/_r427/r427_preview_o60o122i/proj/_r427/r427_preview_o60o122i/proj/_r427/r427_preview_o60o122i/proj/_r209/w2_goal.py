# -*- coding: utf-8 -*-
"""R209-s10 落盘 2/4：GOAL_THREE_TARGETS 新增 §1297（CR 保持 337）"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
BAK=ROOT+'/R17_LEAD_BASELINE/GOAL_THREE_TARGETS.md.before_r209s10_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## §1297 · R209 第十段（2026-11-29）· 容器 vtable 三模板 409 张 + 七槽骨架恒 7 + 32 B 步长 + 73 B 析构族 388 与 slot0 多对一 + 口径订正 1216/1212、假 417、假 396

- **七槽恒定**：容器模板 vtable **409** 张（VectorClass 200 / DynamicVectorClass 195 / TypeList 14，与 RTTI numBase 1/2/3 严格对应），每张连续 `.text` 槽 **恒 7**，零例外。
- **七槽语义**（基准 `0x7eac28`）：slot0 标量删除析构器 24 条/73 B/`ret 4`（自身 vfptr 回写基类表 → 条件释放 `[+4]` → 清 `+4/+0xd/+8` → `test byte[esp+8],1` 二次释放）；slot1 逐元素相等比较 26 条/54 B/`ret 4`；slot2 带容量复制重建 28 条/69 B/`ret 8`（调 `0x7c8e17` 新分配、成功置 `byte[+0xc]=1`）；slot3 清 Items 18 条/39 B/裸 `c3`；slot4 7 条/14 B/`ret 4`（只碰 `+0xc`）；slot5 5 条/12 B/`ret 4`；slot6 `operator[]` 4 条/13 B/`ret 4`（`[ecx+4]` + `[eax+ecx*4]`，零边界检查）。
- **🔴 跨元素类型指纹全等**：`0x7e4db8`(VectorClass of **int**) 与 `0x7eac28`/`0x7eac48`/`0x7eac68`(三个 VectorClass of PAV*TypeClass*) 七槽指纹逐槽全等 `(24,73,4)(26,54,4)(28,69,8)(18,39,'') (7,14,4)(5,12,4)(4,13,4)`；而 `0x7e4dd8`(TypeList of int) 不同 ⇒ VectorClass 是同一模板的 4 次实例化，TypeList 为另一套骨架。
- **32 B 步长**：九张 PaV*TypeClass 系容器表 `0x7eabc8→0x7eabe8→0x7eac08→0x7eac28→0x7eac48→0x7eac68→0x7eac88→0x7eaca8→0x7eacc8` 相邻间距 **8/8 段全 32 B**（反控无 16 B 段）；32 B = COL 4 B（vnptr）+ 7 × 4 B 恰好相合 ⇒ COL 紧贴 vfptr 之前 4 字节无填充。
- **73 B 析构族 388**：抹立即数与 rel32 后 slot0 的 24 条模板全 `.text` 命中 **388**，**每个成员都是某张 vtable 的 slot0**；归属 385 属 409 张容器表、3 属非容器表 `0x7e18fc`(LogicClass)/`0x7e5c54`(CounterClass)/`0x7e6060`(LayerClass)。409 表只对应 385 个不同 slot0 ⇒ **24 张表共用 slot0**，且这 24 张的元素类型均带非平凡析构（分布 10 VC + 14 DVC，体 29～58 条含逐元素析构循环）⇒ **族成员数由元素析构平凡性决定，非模板**。
- **释放/分配底层**：`0x7c8b3d` = operator delete 包装（`push [esp+4]`/`call 0x7c93e8`/`pop ecx`/`ret`），rel32 引用 **4499**；`0x7c8e17` = operator new 包装（`push 1`/`push [esp+8]`/`call 0x7c9442`/`pop ecx`/`pop ecx`/`ret`），引用 **2832**；`0x7c9442` 仅 **2** 处引用（`0x7c8e1d` 与自身尾跳 `0x7c943a`）。
- **立即数引用面**：`0x7e4db8` 101 / `0x7e4dd8` 215 / `0x7eabc8` 10 / `0x7eabe8` 17 / `0x7eac08` 21 / `0x7eac28` 20 / `0x7eac48` 21 / `0x7eac68` 15 / `0x7eac88` 2 / `0x7eaca8` 1 / `0x7eacc8` 1；六张表的 **COL 值在 `.text` 引用数全 0** ⇒ 代码只装 vfptr，COL 仅经 vfptr-4 关系被引用。
- **🔴 口径订正 3 条**（审计 #644 提出、主会话独立复算全部成立）：**C1** 严格 `. ?AV` 口径 = **1216 槽 / 1212 distinct COL**（1218 是放宽 `. ?A` 所致，多的 `0x7eb730`/`0x7eb738` 的 TD 是 `.?AUINIEntry@INIClass@@`/`.?AUINISection@INIClass@@`，结构体无虚函数且其后紧跟 `.rdata` 数据而非 `.text` 槽）；`0x800040` 一 COL 被 **5** 槽引用故槽数 > COL 数。**C2** 子串判据假 **417** 并出现 **8** 个「4 槽例外」，全是 `.?AV?$VectorCursor@...` 包装类（模板名嵌在参数里），正解须前缀锚定 `.?AV?$Template@`。**C3** 8 字节序言 `56 8B F1 8B 46 04 C7 06` 锚点假 **396**（多 8：`0x4e0d80`/`0x4e0e20`/`0x510400`/`0x5104a0`/`0x6f2680`/`0x6f2720`/`0x763ff0`/`0x764050`，均为 29～58 条含派生递减删除序列的更大析构体），388 是精确形状数。
- **台账一致性**：既有「`[esi+0x98]=0x7e4dd8`（TypeList<int>）」与「`0x6a4550` 装 4 张 `.?AVSideClass@@` 表 `0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94`、numBase 10」本轮逐条复验**成立**；据此确认 `0x7e4db8`/`0x7e4dd8` **不是** SideClass 系表。
- **判据**：`_r209/m68_suite.py` **67 断言 0 FAIL**（19 条反控）。**跨家族**：审计 **#644**（deepseek / 25 回合 / 10.10 分 / 无 OVERTIME）TRUE 6 / PARTIAL 1 / FALSE 0 / CANNOT 0，3 条订正全部主会话复算采纳；执行员 **#643**（hy4 / 61 回合 / 10.05 分 / **OVERTIME**）**failed / error_max_turns**，仅落脚本未出结论，执行面证据由主会话亲自取得。
"""
d=open(F,'rb').read()
old_cr=d.count(b'\r')
assert old_cr==337,'CR %d'%old_cr
assert '## §1297'.encode() not in d and '## §1296'.encode() in d
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('old_bytes',len(d),'new_bytes',len(rb),'CR',rb.count(b'\r'))
assert rb.count(b'\r')==337 and rb.startswith(d) and rb.endswith(sec)
print('READBACK OK  sha',hashlib.sha256(rb).hexdigest()[:16])
