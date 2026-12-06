# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=False
SITES=[0x7c97b2,0x7cb38a,0x7cda1e,0x7d1460,0x7d3180,0x7d5b0e,0x7d5b3d,0x7d5bdf,0x7d7ed4,0x7dabe8]
print('=== C10 原始字节 site-8..site+1 ===')
for a in SITES: print('  %x  -8:%s  site:%s'%(a,RAW[X.r2o(a-8):X.r2o(a)].hex(),RAW[X.r2o(a):X.r2o(a)+5].hex()))

def align_chain(site, back=0x120):
    """从 site-back 起线性解码，取与 site 严格对齐的前一条；若失败逐步调整起点直到命中 site 边界"""
    best={}
    for start in range(site-back, site-1):
        o=X.r2o(start)
        seq=list(md.disasm(RAW[o:o+(site-start)+16],start))
        prev=[i for i in seq if i.address+i.size==site]
        hit=[i for i in seq if i.address==site]
        if prev and hit:
            best[start]=(prev[0],hit[0],len(seq))
    if not best: return None
    # 取覆盖指令数最多的那条链（最可信）
    k=max(best,key=lambda k:best[k][2])
    p,h,_=best[k]
    return (hex(k),p.address,hex(p.address),p.mnemonic,p.op_str,p.bytes.hex(),h.mnemonic,h.op_str)
print('=== C10 对齐链（多起点反解，取最长一致链） ===')
p9=[]
for a in SITES:
    r=align_chain(a)
    print('  %x -> %s'%(a,r))
    if r and r[3]=='push' and r[4]=='9': p9.append(a)
print('  push 9 sites =',[hex(x) for x in p9],'count=',len(p9))
