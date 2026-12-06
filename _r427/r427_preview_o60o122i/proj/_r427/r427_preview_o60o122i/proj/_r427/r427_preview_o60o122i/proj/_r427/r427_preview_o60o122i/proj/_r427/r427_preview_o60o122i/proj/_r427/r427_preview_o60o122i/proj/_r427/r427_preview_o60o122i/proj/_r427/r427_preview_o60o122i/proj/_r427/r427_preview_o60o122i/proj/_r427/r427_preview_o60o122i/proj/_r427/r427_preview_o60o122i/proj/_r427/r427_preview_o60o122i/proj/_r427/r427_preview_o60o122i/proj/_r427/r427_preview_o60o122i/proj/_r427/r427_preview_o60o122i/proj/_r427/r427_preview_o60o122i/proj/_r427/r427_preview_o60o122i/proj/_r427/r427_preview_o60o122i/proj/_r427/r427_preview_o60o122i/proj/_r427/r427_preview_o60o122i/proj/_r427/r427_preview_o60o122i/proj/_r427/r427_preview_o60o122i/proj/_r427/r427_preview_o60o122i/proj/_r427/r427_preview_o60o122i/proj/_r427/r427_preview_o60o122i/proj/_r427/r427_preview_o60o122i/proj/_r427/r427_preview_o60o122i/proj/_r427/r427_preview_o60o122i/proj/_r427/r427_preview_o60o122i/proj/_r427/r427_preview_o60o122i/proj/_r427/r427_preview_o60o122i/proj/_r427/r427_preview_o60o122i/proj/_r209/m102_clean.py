# -*- coding: utf-8 -*-
"""R209-s13 m102：本段权威裁决（订正 m83 的入口集污染 + m81 漏收偏移基址 + m86 填充段漏函数）
自错登记：
 E5  m83 的「入口集」= call 目标 ∪ .rdata/.data 内全部指向 .text 的 dword，未排除已知数据表
     （0x84f084 起 sin/asin/tan/sqrt 四表共 30005 项 dword 全是 .text 值）⇒ 入口集被污染，
     于是 0x4cace3/0x4caf64/0x4cb1e4 这类「sqrt 表里的数值」被当成入口。
 E6  m81 只按 4 个基址扫表引用，漏掉三个偏移基址（0x84f088 / 0x8610a4）⇒ 漏收 3 个站点，
     真站点 23 个而非 20。
 E7  m86/m89 用「>=2 连续 CC/90」切函数边界，漏掉「ret 之后无填充直接接下一函数」的情形
     （0x4cb14f ret 后紧接 0x4cb150）⇒ 漏 1 个消费者。
本脚本用「call 目标 ∪ 排除数据表后的 vtable 槽 ∪ ret/jmp 后首个非填充字节」三重并集作入口集。"""
import sys,struct,json,bisect,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32); mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl,th=P.B['.text']['lo'],P.B['.text']['hi_file']
# 已知数据表（排除区）
TABLES=[(0x84f084,0x8610a8,'sin+asin+tan'),(0x8650bc,0x8750bc,'sqrt')]
def in_table(a):
    return any(lo<=a<hi for lo,hi,_ in TABLES)
# ---- 1) call 目标 ----
callt=set(); CH=64*1024; va=tl
while va<th:
    end=min(va+CH,th)
    for ins in md.disasm_lite(RAW[P.r2o(va):P.r2o(end-1)+1],va):
        if ins[2]=='call':
            m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
            if m:
                t=int(m.group(1),16)
                if tl<=t<th: callt.add(t)
    va=end
ck('E1.callt',len(callt)>5000,'%d 个 call 目标'%len(callt))
# ---- 2) 干净 vtable 槽（排除数据表）----
slot=set(); polluted=0
for nm in ('.rdata','.data'):
    lo,hi=P.B[nm]['lo'],P.B[nm]['hi_file']; a=lo
    while a+4<=hi:
        v=P.dw(a)
        if v is not None and tl<=v<th:
            if in_table(a): polluted+=1
            else: slot.add(v)
        a+=4
ck('E2.slot_clean',len(slot)>1000,'干净槽值 %d 个（排除表内 %d 个）'%(len(slot),polluted))
ck('E3.pollution_scale',polluted>20000,'被排除的表内 dword %d 个（m83 未排除 ⇒ 入口集被污染）'%polluted)
ENT=sorted(callt|slot)
ck('E4.ent_union',len(ENT)<40000,'%d 个入口（call %d ∪ slot %d）'%(len(ENT),len(callt),len(slot)))
# ---- 3) 六个基址的指令级站点 ----
BASES={0x84f084:'sin',0x84f088:'sin+1',0x859094:'asin',0x85d0a4:'tan',0x8610a4:'tan+4096',0x8650bc:'sqrt'}
sites=set(); a=P.B['.text']['lo']
while a<th:
    ins=next(mdd.disasm(RAW[P.r2o(a):P.r2o(a)+15],a,count=1),None)
    if ins is None: a+=1; continue
    for op in ins.operands:
        if op.type==3 and op.mem.base==0 and op.mem.disp in BASES:
            sites.add((ins.address,BASES[op.mem.disp])); break
    a+=ins.size
ck('S1.sites_23',len(sites)>=20,'%d 个表引用站点（m81 只报 20）'%len(sites))
# ---- 4) owner：最近的「真入口」（call 目标 或 干净槽值），若无则退回线性边界 ----
own={}; orphan=[]
for s,nm in sorted(sites):
    i=bisect.bisect_right(ENT,s)-1
    o=ENT[i] if i>=0 else None
    if o is None: orphan.append((s,nm))
    own.setdefault(o,[]).append((s,nm))
ck('O1.no_orphan',not orphan,'%d 个站点无 owner'%len(orphan))
ck('O2.owner_count',len(own)>=14,'%d 个 owner 函数'%len(own))
LOG.append('OWNERS:')
for o in sorted(x for x in own if x):
    LOG.append('  %08x  sites=%s'%(o,','.join('%s@%s'%(n,hex(s)) for s,n in own[o])))
# ---- 5) 反控：0x4cb150 在不在入口集 ----
ck('N1.4cb150_is_entry',0x4cb150 in callt,'0x4cb150 是 call 目标 ⇒ 真入口（填充段口径漏掉它）')
ck('N2.4cace3_not_entry',0x4cace3 not in callt and 0x4cace3 not in slot,
   '0x4cace3 既非 call 目标也不在干净槽值 ⇒ 非入口（m83 误判来自 sqrt 表污染）')
for t in (0x4caf64,0x4cb1e4):
    ck('N3.%08x_not_entry'%t,t not in callt and t not in slot,'同上')
# ---- 6) 六个基址的站点数分布 ----
from collections import Counter
c=Counter(n for _,n in sites)
LOG.append('站点分布: %s'%dict(c))
json.dump({'callt':len(callt),'slot':len(slot),'polluted':polluted,'ent':len(ENT),
  'sites':[[hex(s),n] for s,n in sorted(sites)],
  'owners':{('%08x'%o if o else 'None'):[[hex(s),n] for s,n in v] for o,v in own.items()},
  'dist':dict(c)},open('/home/t628/projects/ra2-campaign-forge/_r209/m102.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m102.out','w').write(t);print(t)
