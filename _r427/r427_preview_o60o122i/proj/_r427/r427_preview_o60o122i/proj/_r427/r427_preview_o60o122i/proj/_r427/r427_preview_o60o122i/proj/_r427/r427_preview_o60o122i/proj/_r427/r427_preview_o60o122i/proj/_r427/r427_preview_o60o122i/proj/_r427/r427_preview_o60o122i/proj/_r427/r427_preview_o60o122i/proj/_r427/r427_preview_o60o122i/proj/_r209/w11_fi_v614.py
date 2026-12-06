# -*- coding: utf-8 -*-
"""R209-s10 FACT_INDEX V614：不新增行（门禁硬钉 56 事实 F01..F56），
   改为在 F01 的 statement 末尾以 ⑭ 段补强本轮容器 vtable 实测。"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
SRC=D+'/R17_R131_FACTINDEX_V613/FACT_INDEX.tsv'
VDIR=D+'/R17_R131_FACTINDEX_V614'; NEW=VDIR+'/FACT_INDEX.tsv'
os.makedirs(VDIR,exist_ok=True)
db=open(SRC,'rb').read()
ls=db[:-1].split(b'\n')
assert len(ls)==57 and ls[0].startswith(b'fact_id') and ls[1].startswith(b'F01\t')
f=ls[1].split(b'\t'); assert len(f)==5, len(f)
ADD=('⑭**R209 第十段交付（主会话 _r209/m68_suite.py 67 断言 0 FAIL 含 19 反控；跨家族审计 #644 判 TRUE 6 / PARTIAL 1 / FALSE 0，其 3 条订正由主会话独立复算采纳）**：'
 '**容器模板 vtable 三族全解 + 七槽骨架恒定**。'
 '(a) **口径订正（本条原 1201/1211 是旧扫描产物，本轮给严格口径）**：全 .rdata/.data 中「值为合法 COL 的 4 字节槽」按 **严格 `. ?AV` 前缀** = **1216 槽 / 1212 distinct COL**；放宽到 `. ?A` 得 1218，多出的 `0x7eb730`/`0x7eb738` 其 TD 为 `. ?AUINIEntry@INIClass@@`/`. ?AUINISection@INIClass@@`（**结构体无虚函数**，且其后紧跟 `.rdata` 数据而非 `.text` 槽，**不是 vtable**）；`0x800040`(DropPodLocomotionClass) 一个 COL 被 **5** 槽引用（`0x7e8278`/`0x877000`/`0x877010`/`0x87b17c`/`0x87b18c`）故槽数 1216 > COL 数 1212。'
 '**判据陷阱**：`dword[TD]` 实测 **0x7f9594**（type_info 共享 vftable，**非 0**），故 TD 判据**不可**附加 `dword[TD]==0`，加了任何口径都归零。'
 '(b) **容器模板 409 张、七槽恒定**：RTTI 名须用**前缀**锚定 `. ?AV?$TypeList@|VectorClass@|DynamicVectorClass@`（用**子串**会假得 **417** 张并冒出 **8** 个「4 槽例外」，全是 `. ?AV?$VectorCursor@...` 包装类，模板名嵌在**参数**里）⇒ 真容器表 **409** 张：VectorClass **200** / DynamicVectorClass **195** / TypeList **14**，与 RTTI numBase **1/2/3 一一对应零错位**；每张表从 vfptr 起的连续 `.text` 槽数 **恒为 7**（`{7:409}`，**零例外**），与模板/元素类型/numBase 全无关。'
 '(c) **七槽语义**（基准 `0x7eac28` = VectorClass of InfantryTypeClass*）：slot0 **标量删除析构器** 24 条/73 B/单 `ret 4`（`mov [esi],基类表` → `[+4]` 非空**且** `byte[+0xd]` 非 0 才 `call 0x7c8b3d` → 清 `+4/+0xd/+8` → `test byte[esp+8],1` 再释放）；slot1 逐元素相等比较 26 条/54 B/`ret 4`；slot2 带容量复制重建 28 条/69 B/`ret 8`（`lea eax,[ebp*4]` + `call 0x7c8e17`，成功置 `byte[+0xc]=1`，失败 `xor al,al`）；slot3 清 Items 18 条/39 B/裸 `c3`；slot4 7 条/14 B/`ret 4`（只碰 `+0xc`）；slot5 5 条/12 B/`ret 4`；slot6 `operator[]` 4 条/13 B/`ret 4`（`[ecx+4]` + `[eax+ecx*4]`，**零边界检查**）。'
 '(d) **指纹跨元素类型全等**：`0x7e4db8`(VectorClass **of int**) 与 `0x7eac28`/`0x7eac48`/`0x7eac68`(三 VectorClass of PAV*TypeClass*) 七槽指纹（指令数,跨度,ret 立即数）**逐槽全等** = `(24,73,4)(26,54,4)(28,69,8)(18,39,\'\')(7,14,4)(5,12,4)(4,13,4)`；`0x7e4dd8`(TypeList of int) 不同 ⇒ VectorClass 为同一模板 4 次实例化，TypeList 是另一套骨架。'
 '(e) **32 B 步长**：九张 PaV*TypeClass 系容器表 `0x7eabc8→0x7eabe8→0x7eac08→0x7eac28→0x7eac48→0x7eac68→0x7eac88→0x7eaca8→0x7eacc8` 相邻间距 **8/8 段全 32 B**（反控：无 16 B 段）= **COL 4 B（vnptr）+ 7×4 B** 恰好相合 ⇒ COL 紧贴 vfptr 前 4 字节、中间无填充。'
 '(f) **73 B slot0 模板全 .text 命中 388**（抹 `mov` 的 `.rdata`/`.data` 立即数与 `call` rel32 后逐字节比对；只用 8 字节序言 `56 8B F1 8B 46 04 C7 06` 做锚点会**假得 396**，多 8 个 `0x4e0d80`/`0x4e0e20`/`0x510400`/`0x5104a0`/`0x6f2680`/`0x6f2720`/`0x763ff0`/`0x764050` 均 29～58 条含派生递减删除序列的更大析构体）：**每个成员都是某张 vtable 的 vfptr+0 槽**；归属 **385** 属 409 张容器表、**3** 属非容器表 `0x7e18fc`(LogicClass,11 槽)/`0x7e5c54`(CounterClass,7 槽)/`0x7e6060`(LayerClass,10 槽)。409 表只对应 **385** 个不同 slot0 ⇒ **24 张表共用 slot0**，其元素类型全部带**非平凡析构**（`DistributionObject<PAVCellClass*>`/`SubzoneTrackingStruct`/`HashObject<...>`，体 29～58 条含逐元素析构循环）⇒ **族成员数由元素析构平凡性决定，不是模板**。'
 '(g) **底层与引用面**：`0x7c8b3d` = operator delete 包装（`push [esp+4]`/`call 0x7c93e8`/`pop ecx`/`ret`，rel32 引用 **4499**）；`0x7c8e17` = operator new 包装（`push 1`/`push [esp+8]`/`call 0x7c9442`/`pop ecx`/`pop ecx`/`ret`，引用 **2832**）；`0x7c9442` 仅 **2** 处引用（`0x7c8e1d` + 自身尾跳 `0x7c943a`）。vfptr imm32 计数 **101/215/10/17/21/20/21/15/2/1/1**，而六表 **COL 值（0x803108/0x803138/0x8031a0/0x803168/0x8031d8/0x803210）在 `.text` 引用数全 0** ⇒ 代码只装 vfptr，COL 仅经 vfptr-4 关系被引用。'
 '(h) **QZO14④ 作废**：旧稿称 `0x7e4db8`/`0x7e4dd8` 是「两张 `?AVSideClass@@` 系表」，实测 TD+8 为 `. ?AV?$VectorClass@H@@` / `. ?AV?$TypeList@H@@`（**int 模板实例，与 SideClass 无关**）；真正的 `. ?AVSideClass@@` 表是 **4 张** `0x7f2ec0`/`0x7f2ea4`/`0x7f2e9c`/`0x7f2e94`（numBase 全 **10**，QZN8 原文正确、本轮复验成立）。台账「`[esi+0x98]=0x7e4dd8`（TypeList<int>）」原文**正确**不受影响。'
 '**未取得**：24 张共用 slot0 表的逐表归属；TypeList 七槽与 VectorClass 的逐槽语义差异；`0x7c93e8`/`0x7c9442` 的堆管理分支。')
f[1]=f[1]+ADD.encode('utf-8')
f[3]=f[3]+('；_r209/m68_suite.py（67 断言/19 反控）；_r209/m57.json；_r209/m59.json；_r209/m60_final.json；_r209/m61_gaps.json；_r209/m63_budget.json；_r209/m65_recheck.py；_r209/m67_layout.py；_r209/audit_s10_result.txt').encode('utf-8')
newrow=b'\t'.join(f)
assert newrow.count(b'\t')==4, newrow.count(b'\t')
ls[1]=newrow
new=b'\n'.join(ls)+b'\n'
assert b'\r' not in new
with open(NEW,'xb') as fh: fh.write(new)
rb=open(NEW,'rb').read()
print('V613 %d -> V614 %d bytes, rows %d, CR %d'%(len(db),len(rb),rb.count(b'\n'),rb.count(b'\r')))
print('sha',hashlib.sha256(rb).hexdigest())
assert rb.count(b'\n')==57 and rb.count(b'\r')==0
assert rb.split(b'\n')[0].startswith(b'fact_id')
print('READBACK OK')
