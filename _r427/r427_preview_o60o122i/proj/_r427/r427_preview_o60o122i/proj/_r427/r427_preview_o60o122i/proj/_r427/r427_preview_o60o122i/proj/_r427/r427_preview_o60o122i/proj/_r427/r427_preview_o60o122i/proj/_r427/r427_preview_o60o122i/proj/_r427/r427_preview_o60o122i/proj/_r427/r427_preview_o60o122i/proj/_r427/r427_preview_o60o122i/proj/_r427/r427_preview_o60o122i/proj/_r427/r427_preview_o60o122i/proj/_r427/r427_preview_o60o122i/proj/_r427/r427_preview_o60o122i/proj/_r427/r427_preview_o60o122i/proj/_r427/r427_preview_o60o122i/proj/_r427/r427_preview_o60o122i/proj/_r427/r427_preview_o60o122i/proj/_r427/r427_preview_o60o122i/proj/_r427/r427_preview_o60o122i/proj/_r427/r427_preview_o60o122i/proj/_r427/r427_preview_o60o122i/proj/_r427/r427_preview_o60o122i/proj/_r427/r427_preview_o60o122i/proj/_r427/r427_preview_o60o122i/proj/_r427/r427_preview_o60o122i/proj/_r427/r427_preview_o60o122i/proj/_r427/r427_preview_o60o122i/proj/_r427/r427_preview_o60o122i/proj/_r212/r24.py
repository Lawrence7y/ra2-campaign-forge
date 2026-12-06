# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n,maxb,label):
    print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7d5b79,64,220,'0x7d5b79 full')
print('== 0x7d5b0e in which body? walk 0x7d58f0 reachability==')
lo,hi=X.B['.text']['lo'],X.B['.text']['hi_file']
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
for ent in (0x7d58f0,0x7d571f,0x7d544a):
    v=walk(ent); print(' ent %08x ins=%d covers 0x7d5b0e=%s 0x7d5b3d=%s'%(ent,len(v),0x7d5b0e in v,0x7d5b3d in v))
print('== 0x7d5b0c ctx ==')
dump(0x7d5af0,14,120,'ctx')
