# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'_r211/s0'); import pe_x as X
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
site=0x7dabe8
span=0x20000
seg=R[X.r2o(site-span):X.r2o(site)]
cands=[]
for m in re.finditer(rb'\x55\x8b\xec|\x6a\xff\x68|\x53\x56\x57',seg):
    cands.append(site-span+m.start())
print('cands=%d'%len(cands))
hit=None
for c in reversed(cands):
    v=walk(c)
    if site in v: hit=(c,v); break
if hit:
    c,v=hit; ks=sorted(v)
    print('host=%08x body=%dB ins=%d end=%08x'%(c,ks[-1]+v[ks[-1]].size-c,len(v),ks[-1]))
    print('head:',['%08x %s %s'%(a,v[a].mnemonic,v[a].op_str) for a in ks[:5]])
    print('ctx :',['%08x %s %s'%(a,v[a].mnemonic,v[a].op_str) for a in ks if 0x7dabd0<=a<=0x7dac00])
else:
    print('no host covering site; nearest prologue candidates:',[hex(c) for c in cands[-3:]])
