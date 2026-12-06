# -*- coding: utf-8 -*-
"""R209-s13 m110：权威裁决（disasm_lite 单遍，操作数用字符串切分，无正则）
自错登记（本段主会话）：
 E5 m83 入口集 = call 目标 ∪ .rdata/.data 全部指向 .text 的 dword，未排除已知数据表
    （sin/asin/tan 表 0x84f084..0x8610a8 与 sqrt 表 0x8650bc..0x8750bc 共 30005 项 dword
     全为 .text 值）⇒ 入口集被污染，0x4cace3/0x4caf64/0x4cb1e4 因此被误判为入口。
 E6 m81 只扫 4 个基址，漏收 0x84f088 与 0x8610a4 两个偏移基址 ⇒ 真站点 23 个而非 20。
 E7 m86/m89 的「>=2 连续 CC/90」边界口径漏掉「ret 后紧接下一函数」的 0x4cb150。"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl,th=P.B['.text']['lo'],P.B['.text']['hi_file']
TABLES=[(0x84f084,0x8610a8),(0x8650bc,0x8750bc)]
def in_table(a): return any(lo<=a<hi for lo,hi in TABLES)
BASES={0x84f084:'sin',0x84f088:'sin+1',0x859094:'asin',0x85d0a4:'tan',0x8610a4:'tan+4096',0x8650bc:'sqrt'}
HEX={('%x'%k):v for k,v in BASES.items()}
callt=set(); sites=[]
CH=64*1024; va=tl; nins=0
while va<th:
    end=min(va+CH,th)
    for ins in md.disasm_lite(RAW[P.r2o(va):P.r2o(end-1)+1],va):
        nins+=1
        mn,ops,addr=ins[2],ins[3],ins[0]
        if mn=='call':
            o=ops
            if o.startswith('0x') and ',' not in o and ':' not in o:
                try: t=int(o,16)
                except ValueError: t=0
                if tl<=t<th: callt.add(t)
        if '[' in ops:
            i=ops.find('['); j=ops.find(']',i)
            if j>i:
                for tok in ops[i+1:j].replace('*4','').replace('*2','').replace('*8','').split('+'):
                    tok=tok.strip().replace(' ','')
                    if tok.startswith('0x') and tok[2:] in HEX:
                        sites.append((addr,HEX[tok[2:]])); break
    va=end
ck('E1.nins',nins>1000000,'%d 条'%nins)
ck('E2.callt',len(callt)>5000,'%d 个 call 目标'%len(callt))
sites=sorted(set(sites))
ck('S1.sites_23',len(sites)==23,'%d 个表引用站点（m81 报 20，漏 3：0x4cb18c/0x4cb1e3/0x4cb342）'%len(sites))
from collections import Counter
c=Counter(n for _,n in sites); LOG.append('站点分布: %s'%dict(c))
slot=set(); polluted=0
for nm in ('.rdata','.data'):
    lo,hi=P.B[nm]['lo'],P.B[nm]['hi_file']; a=lo
    while a+4<=hi:
        v=P.dw(a)
        if v is not None and tl<=v<th:
            if in_table(a): polluted+=1
            else: slot.add(v)
        a+=4
ck('E3.slot_clean',len(slot)>1000,'干净槽值 %d 个；被排除的表内 dword %d 个'%(len(slot),polluted))
ENT=sorted(callt|slot)
ck('E4.ent',len(ENT)<45000,'入口 %d 个（call %d ∪ 干净槽 %d）'%(len(ENT),len(callt),len(slot)))
own={}
for s,nm in sites:
    o=ENT[bisect.bisect_right(ENT,s)-1]; own.setdefault(o,[]).append((s,nm))
ck('O1.owner_count',len(own)>=14,'%d 个 owner 函数'%len(own))
LOG.append('OWNERS:')
for o in sorted(own): LOG.append('  %08x %s'%(o,','.join('%s@%s'%(n,hex(s)) for s,n in own[o])))
ck('N1.4cb150_entry',0x4cb150 in callt,'0x4cb150 是 call 目标（填充段口径漏掉）')
ck('N2.4cace3_not_entry',0x4cace3 not in callt and 0x4cace3 not in slot,'sqrt 表污染造成 m83 误判')
ck('N3.4caf64_not_entry',0x4caf64 not in callt and 0x4caf64 not in slot,'同上')
ck('N4.4cb1e4_not_entry',0x4cb1e4 not in callt and 0x4cb1e4 not in slot,'同上')
json.dump({'nins':nins,'callt':len(callt),'slot':len(slot),'polluted':polluted,'ent':len(ENT),
  'sites':[[hex(s),n] for s,n in sites],'dist':dict(c),
  'owners':{hex(o):[[hex(s),n] for s,n in v] for o,v in own.items()}},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m110.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m110.out','w').write(t);print(t)
