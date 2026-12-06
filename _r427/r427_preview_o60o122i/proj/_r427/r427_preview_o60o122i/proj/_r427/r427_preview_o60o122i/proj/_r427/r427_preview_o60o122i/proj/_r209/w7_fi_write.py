# -*- coding: utf-8 -*-
"""R209-s10 FACT_INDEX V614：新增 F57（容器 vtable 三模板 + 七槽骨架 + 388 族 + 三条口径订正）。
   纪律：先写版本目录（wx），回读校验，再改指针与三处门禁常量。"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
SRC=D+'/R17_R131_FACTINDEX_V613/FACT_INDEX.tsv'
VDIR=D+'/R17_R131_FACTINDEX_V614'; NEW=VDIR+'/FACT_INDEX.tsv'
os.makedirs(VDIR,exist_ok=True)
assert not os.path.exists(NEW), 'V614 exists'
db=open(SRC,'rb').read()
sha_old=hashlib.sha256(db).hexdigest(); n_old=len(db)
ls=db.split(b'\n'); assert ls[-1]==b'' and len(ls)==58
S=('F57\t'
'容器模板 vtable 三族全解（实测，非推断）：(1) 全 .rdata/.data 中「值为合法 COL 的 4 字节槽」严格 `. ?AV` 前缀口径 = **1216 槽 / 1212 distinct COL**；容器模板（RTTI 名**前缀**锚定 `. ?AV?$TypeList@|VectorClass@|DynamicVectorClass@`，不可用子串，否则假 417 并冒出 8 个 `.?AV?$VectorCursor@...` 包装类的「4 槽例外」）= **409 张**：VectorClass **200** / DynamicVectorClass **195** / TypeList **14**，与 RTTI numBase 1/2/3 一一对应零错位。(2) 每张容器表从 vfptr 起的连续 `.text` 槽数 **恒为 7**（`{7:409}`，**零例外**），与模板、元素类型、numBase 全无关。(3) 七槽语义（基准 0x7eac28）：slot0 标量删除析构器 24 条/73 B/单 ret 4；slot1 逐元素相等比较 26 条/54 B/ret 4；slot2 带容量复制重建 28 条/69 B/ret 8（调 0x7c8e17 新分配、成功置 byte[+0xc]=1）；slot3 清 Items 18 条/39 B/裸 c3；slot4 7 条/14 B/ret 4（只碰 +0xc）；slot5 5 条/12 B/ret 4；slot6 operator[] 4 条/13 B/ret 4（[ecx+4] + [eax+ecx*4]，零边界检查）。(4) 指纹跨元素类型**全等**：0x7e4db8(VectorClass of **int**) 与 0x7eac28/0x7eac48/0x7eac68(三 VectorClass of PAV*TypeClass*) 七槽指纹逐槽相同 (24,73,4)(26,54,4)(28,69,8)(18,39,\'\')(7,14,4)(5,12,4)(4,13,4)；0x7e4dd8(TypeList of int) 不同。(5) 32 B 步长：九张 PaV*TypeClass 系表 0x7eabc8→0x7eabe8→0x7eac08→0x7eac28→0x7eac48→0x7eac68→0x7eac88→0x7eaca8→0x7eacc8 相邻间距 8/8 段全 32 B（反控无 16 B 段）= COL 4 B(vnptr) + 7×4 B 恰好相合。(6) 73 B slot0 模板全 .text 命中 **388**，每个成员都是某张 vtable 的 vfptr+0 槽；归属 385 属 409 张容器表、3 属非容器表 0x7e18fc(LogicClass)/0x7e5c54(CounterClass)/0x7e6060(LayerClass)；409 表只对应 385 个不同 slot0 ⇒ 24 张表共用 slot0，其元素类型全部带非平凡析构（DistributionObject<PAVCellClass*>/SubzoneTrackingStruct/HashObject<...>，体 29～58 条含逐元素析构循环）⇒ **族成员数由元素析构平凡性决定，不是模板**。(7) 底层：0x7c8b3d = operator delete 包装（push [esp+4]/call 0x7c93e8/pop ecx/ret，rel32 引用 4499）；0x7c8e17 = operator new 包装（push 1/push [esp+8]/call 0x7c9442/pop ecx/pop ecx/ret，引用 2832）；0x7c9442 仅 2 处引用（0x7c8e1d + 自身尾跳 0x7c943a）。(8) vfptr imm32 引用面 101/215/10/17/21/20/21/15/2/1/1，而六表 COL 值(0x803108/0x803138/0x8031a0/0x803168/0x8031d8/0x803210)在 .text 引用数**全 0** ⇒ 代码只装 vfptr。\t'
'[已证]\t'
'lead/next_re_20261117_r14/R14_COMMON.md#2.247；lead/next_re_20261117_r14/R17_R131_FACTINDEX_V614/FACT_INDEX.tsv；_r209/m68_suite.py（67 断言 0 FAIL，19 反控）；_r209/m57.json；_r209/m59.json；_r209/m60_final.json；_r209/m61_gaps.json；_r209/m63_budget.json；_r209/m65_recheck.py；_r209/m67_layout.json；_r209/audit_s10_result.txt\t'
'三条口径陷阱（同改数据与常量仍可过摘要门禁，本行只钉口径不钉真值）：**C1** 严格 .?AV = 1216 槽/1212 COL，放宽 .?A 得 1218，多出的 0x7eb730/0x7eb738 其 TD 是 .?AUINIEntry@INIClass@@/.?AUINISection@INIClass@@（结构体无虚函数、其后紧跟 .rdata 数据非 .text 槽，**不是 vtable**）；0x800040(DropPodLocomotionClass) 一 COL 被 5 槽引用故槽数>COL 数。**C2** 子串判据假 417 + 8 个 VectorCursor 包装类 4 槽例外。**C3** 8 字节序言 56 8B F1 8B 46 04 C7 06 锚点假 396（多 8：0x4e0d80/0x4e0e20/0x510400/0x5104a0/0x6f2680/0x6f2720/0x763ff0/0x764050，均 29～58 条含派生递减删除序列的更大析构体），388 是精确形状数。另一判据陷阱：dword[TD] 实测 0x7f9594（type_info 共享 vftable，**非 0**），故 TD 判据不可附加 dword[TD]==0，加了任何口径都归零。**QZO14④ 作废**：0x7e4db8/0x7e4dd8 被旧稿称为两张 ?AVSideClass@@ 系表，实测为 ?AV?$VectorClass@H@@ / ?AV?$TypeList@H@@；真正的 .?AVSideClass@@ 表是 4 张 0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94（numBase 全 10）。未取得：24 张共用 slot0 表的逐表归属；TypeList 七槽与 VectorClass 的逐槽语义差异；0x7c93e8/0x7c9442 堆管理分支')
row=S.encode('utf-8')
assert b'\r' not in row and row.count(b'\t')==4, row.count(b'\t')
new=db+row+b'\n'
with open(NEW,'xb') as f: f.write(new)
rb=open(NEW,'rb').read()
sha_new=hashlib.sha256(rb).hexdigest()
print('V613 %d B sha %s'%(n_old,sha_old[:16]))
print('V614 %d B sha %s'%(len(rb),sha_new[:16]))
assert rb.startswith(db) and rb.count(b'\r')==0
assert rb.count(b'\n')==59
print('rows',rb.count(b'\n'),'cols last row',rb.split(b'\n')[56].count(b'\t'))
print('READBACK OK')
