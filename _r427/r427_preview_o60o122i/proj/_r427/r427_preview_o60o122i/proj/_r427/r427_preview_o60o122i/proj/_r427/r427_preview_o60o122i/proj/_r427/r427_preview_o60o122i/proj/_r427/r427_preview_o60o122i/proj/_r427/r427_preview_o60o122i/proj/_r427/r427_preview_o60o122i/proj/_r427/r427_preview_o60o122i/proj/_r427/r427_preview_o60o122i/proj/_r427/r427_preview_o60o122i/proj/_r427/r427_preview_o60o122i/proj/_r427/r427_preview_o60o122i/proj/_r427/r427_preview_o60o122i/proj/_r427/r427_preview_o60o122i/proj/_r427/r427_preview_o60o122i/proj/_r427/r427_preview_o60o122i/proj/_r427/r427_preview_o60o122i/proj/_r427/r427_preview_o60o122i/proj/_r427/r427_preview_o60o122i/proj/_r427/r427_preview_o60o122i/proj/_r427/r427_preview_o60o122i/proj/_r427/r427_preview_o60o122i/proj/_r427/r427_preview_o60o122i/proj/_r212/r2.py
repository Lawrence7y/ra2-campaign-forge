# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def cfg(start,limit=6000):
    todo=[start]; done={}; tails=[]; calls=[]
    while todo and len(done)<limit:
        a=todo.pop()
        if a in done or not (lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+2048],a):
            if i.address in done: break
            done[i.address]=i; m=i.mnemonic
            if m=='call':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                calls.append((i.address,t))
            if m.startswith('ret'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t<i.address and t not in done: todo.append(t)
                else: tails.append((i.address,t))
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
                continue
            if m in ('int3','hlt'): break
    ks=sorted(done); end=ks[-1]+done[ks[-1]].size
    return done,ks,end-start,tails,calls
for va in [0x7d386a,0x7d36ac,0x7d36d5,0x7cda56,0x7cd9f5]:
    d,ks,sz,tails,calls=cfg(va)
    print('=== %08x body=%dB ins=%d tails=%s'%(va,sz,len(d),tails[:3]))
    print('   calls:',[(hex(a),hex(t) if t else None) for a,t in calls][:12])
    for a in ks: 
        i=d[a]; print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print("=== IAT extra ===")
for va in [0x7e12d8,0x7e12dc,0x7e12d0]:
    print(hex(va),X.iatn(va))
