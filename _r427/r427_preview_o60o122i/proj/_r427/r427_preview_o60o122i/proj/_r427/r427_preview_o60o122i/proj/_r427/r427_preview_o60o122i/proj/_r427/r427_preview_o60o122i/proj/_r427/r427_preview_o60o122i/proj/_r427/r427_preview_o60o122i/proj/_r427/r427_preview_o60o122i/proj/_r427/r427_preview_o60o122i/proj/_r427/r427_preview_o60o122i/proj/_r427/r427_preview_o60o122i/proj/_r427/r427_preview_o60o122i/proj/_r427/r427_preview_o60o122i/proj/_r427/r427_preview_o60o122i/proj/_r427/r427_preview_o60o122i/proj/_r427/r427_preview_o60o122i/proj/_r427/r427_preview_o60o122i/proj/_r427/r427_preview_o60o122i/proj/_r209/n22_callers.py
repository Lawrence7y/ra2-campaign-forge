# -*- coding: utf-8 -*-
"""三 0x67b7xx 装载器的调用点上下文：返回值落点、是否写入 House 三容器字段 +0x14c/+0x168/+0x184、
   以及 0x86e0d8 指针串单调性复核。"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
def lin(va,lim=3000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
SITES={0x67bb10:['0x66fa31','0x670648','0x6706b0','0x670718','0x670780','0x6707e8'],
       0x67b8f0:['0x66f9e4'],0x67b720:['0x66fa60']}
R={'sites':{},'array':{}}
for h,ss in SITES.items():
    for s in ss:
        s=int(s,16)
        win=list(md.disasm(RAW[P.r2o(s):P.r2o(s)+0x60],s))
        R['sites']['0x%06x->0x%06x'%(s,h)]={'after':['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in win[:12]],
             'house_off':[('0x%06x'%i.address,i.op_str) for i in win if re.search(r'\[e[a-z]{2} \+ 0x1(4c|68|84)\]',i.op_str)]}
# 调用者函数体归属（回溯入口）
def back(s,lim=0x400):
    a=s
    while a>s-lim:
        o=P.r2o(a-1)
        if o is None: break
        a-=1
        if RAW[o-1] in (0xc3,) and (RAW[o-1]==0xc3):
            return a
    return None
for s in (0x66f9e4,0x66fa60,0x66fa31):
    # 从候选入口解到 hit
    best=None
    for cand in range(s-0x300,s,1):
        I=lin(cand,lim=s-cand+8)
        if I and I[-1].address<=s+8 and any(i.address==s for i in I) and len(I)>20:
            best=cand;break
    R['sites'].setdefault('entries',{})['0x%06x'%s]=('0x%06x'%best) if best else None
# 指针串单调性
lo,hi=0x86e0d8,0x874cdc
ent=[P.dw(a) for a in range(lo,hi+1,4)]
d=[b-a for a,b in zip(ent,ent[1:])]
R['array']={'lo':'0x%06x'%lo,'hi':'0x%06x'%hi,'n':len(ent),
  'monotonic_strict':all(x>0 for x in d),'delta_min':min(d),'delta_max':max(d),
  'first':'0x%06x'%ent[0],'last':'0x%06x'%ent[-1],
  'all_text':all(P.where(v)=='.text' for v in ent),
  'idx_67b720':ent.index(0x67b720) if 0x67b720 in ent else None,
  'idx_67b8f0':ent.index(0x67b8f0) if 0x67b8f0 in ent else None,
  'idx_67bb10':ent.index(0x67bb10) if 0x67bb10 in ent else None,
  'outside_next_val':'0x%08x'%P.dw(lo-4),'outside_prev_val':'0x%08x'%P.dw(hi+4)}
json.dump(R,open('_r209/n22_callers.json','w'),indent=1)
print(json.dumps(R,indent=1)[:3000])
