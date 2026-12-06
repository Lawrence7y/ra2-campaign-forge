# -*- coding: utf-8 -*-
"""R212: __setenvp / __setargv 归属定位（0x7d5af2 与 0x7dabe8 的真实宿主入口）"""
import sys,struct,re
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def walk(start,limit=40000):
    todo=[start]; vis={}
    while todo and len(vis)<limit:
        a=todo.pop()
        if a in vis or not(lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+4096],a):
            if i.address in vis: break
            vis[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
    return vis
def find_host(site, span=0x4000):
    seg=R[X.r2o(site-span):X.r2o(site)]
    cands=[]
    for m in re.finditer(rb'\x55\x8b\xec|\x6a\xff\x68',seg):
        cands.append(site-span+m.start())
    for c in reversed(cands):
        v=walk(c)
        if site in v:
            ks=sorted(v); return c,ks[-1]+v[ks[-1]].size-c,len(v),ks[-1]
    return None,None,None,None
for s in (0x7d5b0e,0x7d5b3d,0x7dabe8,0x7d5bdf):
    e,sz,n,end=find_host(s)
    print('site %08x host=%s body=%s ins=%s end=%s'%(s,hex(e) if e else '?',sz,n,hex(end) if end else '?'))
# 0x7d5af2 是否可达自 0x7d58f0？
for ent in (0x7d58f0,):
    v=walk(ent); print('0x7d58f0 covers 0x7d5af2=%s 0x7d5b0e=%s'%(0x7d5af2 in v,0x7d5b0e in v))
# 0x7d5af2 前缀字节
print('bytes 0x7d5ae8..0x7d5b00:',R[X.r2o(0x7d5ae8):X.r2o(0x7d5b00)].hex())
for i in list(X.md_d.disasm(R[X.r2o(0x7d5ae0):X.r2o(0x7d5b00)],0x7d5ae0))[:8]:
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
