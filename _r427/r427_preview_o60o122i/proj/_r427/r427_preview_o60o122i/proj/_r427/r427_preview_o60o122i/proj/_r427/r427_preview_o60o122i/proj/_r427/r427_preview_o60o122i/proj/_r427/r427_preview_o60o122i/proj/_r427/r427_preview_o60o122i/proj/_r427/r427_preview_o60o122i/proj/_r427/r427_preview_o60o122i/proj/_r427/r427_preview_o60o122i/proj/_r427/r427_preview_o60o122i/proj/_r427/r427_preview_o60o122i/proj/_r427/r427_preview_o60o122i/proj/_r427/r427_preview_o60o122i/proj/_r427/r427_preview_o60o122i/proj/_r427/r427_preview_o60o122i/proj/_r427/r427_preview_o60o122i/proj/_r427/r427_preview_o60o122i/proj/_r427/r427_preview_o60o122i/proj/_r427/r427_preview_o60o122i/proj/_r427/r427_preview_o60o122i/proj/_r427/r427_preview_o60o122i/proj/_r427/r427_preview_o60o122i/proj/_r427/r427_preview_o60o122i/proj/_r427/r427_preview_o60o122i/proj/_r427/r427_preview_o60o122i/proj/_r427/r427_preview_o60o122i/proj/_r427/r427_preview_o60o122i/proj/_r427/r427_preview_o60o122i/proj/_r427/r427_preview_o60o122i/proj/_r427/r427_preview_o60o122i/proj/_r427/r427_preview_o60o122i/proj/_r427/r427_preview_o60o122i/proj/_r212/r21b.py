# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def cfg(start,limit=30000):
    todo=[start]; done={}
    while todo and len(done)<limit:
        a=todo.pop()
        if a in done or not (lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+4096],a):
            if i.address in done: break
            done[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t<i.address and t not in done: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
    ks=sorted(done); return done,ks,ks[-1]+done[ks[-1]].size-start
for ent,members in ((0x7d5a2e,(0x7d5a71,0x7d5acd,0x7d5b0e,0x7d5b3d)),
                    (0x7d5b79,(0x7d5b8b,0x7d5bdf)),
                    (0x6bb9a0,(0x6be0cb,0x6be14e,0x6be15b,0x6be161)),
                    (0x7d3482,(0x7d34d3,0x7d35a6,0x7d360e,0x7d3613)),
                    (0x7dabe8-M_E if False else 0x7da9cd,(0x7dabe8,))):
    d,ks,sz=cfg(ent)
    print('== 0x%08x body=%dB ins=%d end=%08x'%(ent,sz,len(d),ks[-1]))
    for m in members: print('   member %08x covered=%s'%(m,m in d))
    for a in ks[-6:]:
        i=d[a]; print('   tail %08x %-9s %s'%(a,i.mnemonic,i.op_str))
# init table containment (flat dword array)
print('== init table xc1/xc2 dword membership ==')
slots=[]
for a,b in ((0x812000,0x815da4),(0x815da8,0x815dbc)):
    for va in range(a,b,4):
        slots.append((va,struct.unpack_from('<I',R,X.r2o(va))[0]))
print('total slots=%d'%len(slots))
for t in (0x7d386a,0x7d36ac,0x7d36d5,0x7d3482,0x7d3374,0x7d9fac,0x7d9fbd,0x6be0cb,0x7dc1aa,0x7cd917,0x7d5f31,0x7c979c,0x7cb33d):
    print('  %08x -> %s'%(t,[hex(v) for v,p in slots if p==t]))
print('xc2 detail:',[(hex(v),hex(p)) for v,p in slots if v>=0x815da8])
print('xc1 count in .text range:',sum(1 for v,p in slots if 0x401000<=p<0x7e038d))
