# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def walk(start,limit=80000):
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
for t in (0x7cb3e5,0x7d5791,0x7de12f,0x7d9fbd,0x7d9fac):
    v=walk(t); ks=sorted(v)
    print('===== %08x bytes=%d insns=%d rets=%d'%(t,ks[-1]+v[ks[-1]].size-t,len(v),sum(1 for a in ks if v[a].mnemonic.startswith('ret'))))
    for a in ks: print('  %08x  %-22s %s'%(a,v[a].mnemonic,v[a].op_str))
