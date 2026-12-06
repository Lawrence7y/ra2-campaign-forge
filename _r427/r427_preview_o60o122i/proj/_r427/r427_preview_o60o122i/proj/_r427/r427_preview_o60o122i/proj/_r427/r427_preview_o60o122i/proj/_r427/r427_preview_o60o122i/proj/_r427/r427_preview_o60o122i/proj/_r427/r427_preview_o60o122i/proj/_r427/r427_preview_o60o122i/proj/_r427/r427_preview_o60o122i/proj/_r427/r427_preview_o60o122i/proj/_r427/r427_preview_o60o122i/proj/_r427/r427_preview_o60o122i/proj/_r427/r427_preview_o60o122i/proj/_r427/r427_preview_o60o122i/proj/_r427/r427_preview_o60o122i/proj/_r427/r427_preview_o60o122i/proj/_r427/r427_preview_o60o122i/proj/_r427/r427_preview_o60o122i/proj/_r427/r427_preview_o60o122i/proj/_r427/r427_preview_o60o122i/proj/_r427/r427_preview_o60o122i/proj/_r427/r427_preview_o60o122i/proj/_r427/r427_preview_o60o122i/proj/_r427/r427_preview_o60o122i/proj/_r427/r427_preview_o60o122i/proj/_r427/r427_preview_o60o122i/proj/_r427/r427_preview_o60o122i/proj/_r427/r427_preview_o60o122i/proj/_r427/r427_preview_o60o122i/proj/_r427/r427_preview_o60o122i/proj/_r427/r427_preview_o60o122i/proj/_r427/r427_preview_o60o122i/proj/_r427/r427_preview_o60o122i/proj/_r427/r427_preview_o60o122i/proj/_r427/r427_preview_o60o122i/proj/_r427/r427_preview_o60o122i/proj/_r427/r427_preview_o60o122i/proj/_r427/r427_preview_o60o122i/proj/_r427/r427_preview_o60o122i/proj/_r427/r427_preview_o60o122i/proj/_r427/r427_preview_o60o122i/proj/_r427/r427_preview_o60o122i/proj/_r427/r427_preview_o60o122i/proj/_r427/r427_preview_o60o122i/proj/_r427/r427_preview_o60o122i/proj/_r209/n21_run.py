# -*- coding: utf-8 -*-
"""0x872278 所在「等步长 .text 指针串」的边界与规模（步长规则界定，不用全 .data 洪水扩散）"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
def istext(v): return v is not None and TLO<=v<THI
def lin(va,lim=2000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
SEED=0x872278
lo=hi=SEED
while True:
    a=P.dw(lo-4);b=P.dw(lo)
    if not(istext(a) and 0x200<=b-a<=0x300): break
    lo-=4
while True:
    a=P.dw(hi);b=P.dw(hi+4)
    if not(istext(b) and 0x200<=b-a<=0x300): break
    hi+=4
ent=[P.dw(a) for a in range(lo,hi+1,4)]
def fp(v):
    I=lin(v);return (len(I),I[-1].address+I[-1].size-v if I else 0,[x.op_str for x in I if x.mnemonic in('ret','retn')])
R={'run_lo':'0x%06x'%lo,'run_hi':'0x%06x'%hi,'n':len(ent),
   'first':'0x%06x'%ent[0],'last':'0x%06x'%ent[-1],
   'deltas':sorted(set(b-a for a,b in zip(ent,ent[1:]))),
   'hosts':{},
   'fp_set':sorted(set(str(fp(v)) for v in ent)),
   'neg_before_val':'0x%08x'%P.dw(lo-4),'neg_after_val':'0x%08x'%P.dw(hi+4),
   'neg_before_text':istext(P.dw(lo-4)),'neg_after_text':istext(P.dw(hi+4)),
   'code_region':['0x%06x'%min(ent),'0x%06x'%max(ent)]}
for h in (0x67bb10,0x67b8f0,0x67b720):
    R['hosts']['0x%06x'%h]={'index_in_run':ent.index(h) if h in ent else None,
      'table_slot':'0x%06x'%(lo+4*ent.index(h)) if h in ent else None,'fp':fp(h)}
# 表内每个条目的入口是否都有相同线性形状；同时给出这三宿主是否相邻
idx=sorted(ent.index(h) for h in (0x67bb10,0x67b8f0,0x67b720) if h in ent)
R['host_indices']=idx
R['host_gaps']=[b-a for a,b in zip(idx,idx[1:])]
json.dump(R,open('_r209/n21_run.json','w'),indent=1)
print(json.dumps(R,indent=1))
