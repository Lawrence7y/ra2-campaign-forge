# -*- coding: utf-8 -*-
"""R209-s10 落盘 4/4：STATUS_BOARD 追加第 209 轮第十段（全 LF，CR 保持 0，总行数 <= 300）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BAK=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s10_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = "\n## 🟢 R17 第 209 轮 · 第十段（2026-11-29）· 容器 vtable 三模板 409 张（每表恒 7 槽 + 32 B 步长）+ 七槽语义全解 + 73 B 析构族 388 实例与 slot0 多对一 + 🔴 QZO14④ 定性订正\n\n**取得（新事实 8 条 + 订正 4 条）.** ① **三模板 409 张、七槽恒定**：容器模板 vtable 共 409 张（VectorClass 200 / DynamicVectorClass 195 / TypeList 14，与 RTTI numBase 1/2/3 一一对应零错位），每张从 vfptr 起的连续 `.text` 槽数**恒为 7**（`{7:409}`，零例外），与模板/元素类型/numBase 全无关。② **七槽语义全解**（基准 `0x7eac28`）：slot0 标量删除析构器 24 条/73 B/单 `ret 4`（`mov [esi],基类表` → `[+4]` 非空且 `byte[+0xd]` 非 0 才 `call 0x7c8b3d` → 清 `+4/+0xd/+8` → `test byte[esp+8],1` 再释放）；slot1 逐元素相等比较 26 条/54 B/`ret 4`；slot2 带容量复制重建 28 条/69 B/`ret 8`（`lea eax,[ebp*4]` + `call 0x7c8e17`，成功置 `byte[+0xc]=1`）；slot3 清 Items 18 条/39 B/裸 `c3`；slot4 7 条/14 B/`ret 4`（只碰 `+0xc`）；slot5 5 条/12 B/`ret 4`；slot6 `operator[]` 4 条/13 B/`ret 4`（`[ecx+4]` + `[eax+ecx*4]`，**零边界检查**）。③ 🔴 **指纹跨元素类型全等**：`0x7e4db8`(VectorClass of **int**) 与 `0x7eac28`/`0x7eac48`/`0x7eac68`(三 VectorClass of PAV*TypeClass*) 七槽指纹逐槽全等 `(24,73,4)(26,54,4)(28,69,8)(18,39,'')(7,14,4)(5,12,4)(4,13,4)`；`0x7e4dd8`(TypeList of int) 不同 ⇒ VectorClass 是同一模板 4 次实例化。④ **32 B 步长**：`0x7eabc8→0x7eabe8→0x7eac08→0x7eac28→0x7eac48→0x7eac68→0x7eac88→0x7eaca8→0x7eacc8` 相邻间距 **8/8 段全 32 B**（反控无 16 B 段），32 B = COL 4 B（vnptr）+ 7×4 B 恰好相合 ⇒ COL 紧贴 vfptr 前 4 字节无填充。⑤ **73 B 族 388 实例**：抹立即数与 rel32 后全 `.text` 命中 388，**每个成员都是某张 vtable 的 vfptr+0 槽**；归属 385 属 409 张容器表、3 属非容器表 `0x7e18fc`(LogicClass)/`0x7e5c54`(CounterClass)/`0x7e6060`(LayerClass)。⑥ **409→385 多对一成因**：24 张表共用 slot0，其元素类型全部带**非平凡析构**（`DistributionObject<PAVCellClass*>`/`SubzoneTrackingStruct`/`HashObject<...>`），slot0 体 29～58 条含逐元素析构循环 ⇒ **族成员数由元素析构平凡性决定，不是模板**。⑦ **释放/分配底层**：`0x7c8b3d` = operator delete 包装（rel32 引用 **4499**），`0x7c8e17` = operator new 包装（引用 **2832**），`0x7c9442` 仅 **2** 处引用（`0x7c8e1d` + 自身尾跳 `0x7c943a`）。⑧ **立即数面**：vfptr imm32 计数 101/215/10/17/21/20/21/15/2/1/1，而**六张表的 COL 值在 `.text` 引用数全 0** ⇒ 代码只装 vfptr。\n\n**🔴 订正 4 条.** **E1（QZO14④ 作废）**：原文称 `0x7e4db8`/`0x7e4dd8` 是「两张 `?AVSideClass@@` 系表」，实测 TD+8 为 `.?AV?$VectorClass@H@@` 与 `.?AV?$TypeList@H@@`（int 模板实例，与 SideClass 无关）；真正的 `.?AVSideClass@@` 表是 **4 张** `0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94`（numBase 全 10，QZN8 原文正确）。台账「`[esi+0x98]=0x7e4dd8`(TypeList<int>)」原文正确不受影响。**C1（COL 槽口径）**：严格 `. ?AV` = **1216 槽 / 1212 distinct COL**；1218 是放宽 `. ?A` 所致，多的 `0x7eb730`/`0x7eb738` 的 TD 为 `.?AUINIEntry@INIClass@@`/`.?AUINISection@INIClass@@`（结构体无虚函数、其后紧跟 `.rdata` 数据，非 vtable）；`0x800040` 一 COL 被 5 槽引用故槽数>COL 数。**C2（子串判据假 417）**：含 8 个「4 槽例外」全为 `.?AV?$VectorCursor@...` 包装类（模板名嵌在参数里），正解须**前缀**锚定。**C3（8 字节锚假 396）**：多 8 个（`0x4e0d80`/`0x4e0e20`/`0x510400`/`0x5104a0`/`0x6f2680`/`0x6f2720`/`0x763ff0`/`0x764050`）均为 29～58 条含派生递减删除序列的更大析构体，**388 是精确形状数**。另 `dword[TD]` 实测 `0x7f9594`（type_info 共享 vftable，非 0）⇒ TD 判据**不可**附加 `dword[TD]==0`。\n\n**判据与跨家族.** `_r209/m68_suite.py` **67 断言 0 FAIL**（S1 13/S2 7/S3 6/S4 6/S5 8/S6 2/S7 10/S8 3/S9 2，含 **19 条反控**）。审计 **#644**（deepseek / 25 回合 / 10.10 分 / 无 OVERTIME）7 项 TRUE **6** / PARTIAL **1**（A1 口径）/ FALSE **0** / CANNOT **0**，3 条订正全部主会话独立复算采纳。执行员 **#643**（hy4 / 61 回合 / 10.05 分 / **OVERTIME**）**status=failed / error_max_turns**，仅落 `_r209/exec_s10.py` 未产出结论 ⇒ 执行面证据全部由主会话亲自取得，如实记录。\n\n**纪律.** 全程未对整段 `.text` 开 `md.detail=True`；全段计数改用纯字节 rel32/imm32 单遍扫描（4.06 MB 一次遍历），仅命中地址单独 `count=1` 定体；一次慢速全段扫描按**精确 PID** 终止（未用 `pkill`），收口前确认无孤儿进程。`gamemd.exe` sha256 前缀 `73201cc0…3476`。\n"
d=open(F,'rb').read()
assert d.count(b'\r')==0
lines=d.count(b'\n')
print('board lines before',lines)
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
nl=rb.count(b'\n')
print('board lines after',nl,'CR',rb.count(b'\r'))
assert rb.count(b'\r')==0
assert rb.startswith(d) and rb.endswith(sec)
print('READBACK OK sha',hashlib.sha256(rb).hexdigest()[:16])
print('ARCH CR',open(A,'rb').read().count(b'\r'),'ARCH lines',open(A,'rb').read().count(b'\n'))
