# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def cfg(start,limit=20000):
    todo=[start]; done={}; tails=[]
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
                else: tails.append((i.address,t))
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
    ks=sorted(done); return done,ks,ks[-1]+done[ks[-1]].size-start,tails
# find prologue candidates preceding 0x6be0cb
cands=[]
start=0x6bdd00
o=X.r2o(start); buf=R[o:X.r2o(0x6be0cb)]
idx=0
while True:
    i=buf.find(b'\x55\x8b\xec',idx)
    if i<0: break
    cands.append(start+i); idx=i+1
print('prologue candidates:',[hex(c) for c in cands])
for c in cands:
    d,ks,sz,tl=cfg(c)
    cover = 0x6be0cb in d
    print(' cand %08x body=%dB ins=%d covers_6be0cb=%s ends=%08x tails=%s'%(c,sz,len(d),cover,ks[-1],tl[:2]))
    if cover:
        # check prologue boundary validity: is there a ret/int3 gap right before c?
        print('   bytes before:',R[X.r2o(c)-8:X.r2o(c)].hex())
        for a in ks:
            if 0x6be0a0<=a<=0x6be160:
                i=d[a]; print('    %08x %-9s %s'%(a,i.mnemonic,i.op_str))
