# -*- coding: utf-8 -*-
import sys,struct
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
print('bytes 0x7cd93b..0x7cd9a0:',R[X.r2o(0x7cd93b):X.r2o(0x7cd9a0)].hex())
for ent in (0x7cd93c,0x7cd93d,0x7cd940,0x7cd944):
    v=walk(ent); ks=sorted(v)
    print('ent %08x body=%dB ins=%d covers 0x7cd94e=%s'%(ent,ks[-1]+v[ks[-1]].size-ent,len(v),0x7cd94e in v))
print('--- 0x7cd944 体 ---')
v=walk(0x7cd944); ks=sorted(v)
for a in ks: print('   %08x %-9s %s'%(a,v[a].mnemonic,v[a].op_str))
print('--- 0x7cd917 体逐条（含前导对齐）---')
v=walk(0x7cd917); ks=sorted(v)
for a in ks: print('   %08x %-9s %s'%(a,v[a].mnemonic,v[a].op_str))
