# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def cfg(start,limit=8000):
    todo=[start]; done={}; tails=[]
    while todo and len(done)<limit:
        a=todo.pop()
        if a in done or not (lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+2048],a):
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
d,ks,sz,tl=cfg(0x7d5f31)
print('=== 0x7d5f31 body=%dB ins=%d tails=%s'%(sz,len(d),tl))
for a in ks: print('   %08x %-9s %s'%(a,d[a].mnemonic,d[a].op_str))
print('=== site 0x7dc6fc context ===')
for i in list(X.md_d.disasm(R[X.r2o(0x7dc6e0):X.r2o(0x7dc6e0)+64],0x7dc6e0)): print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('=== callers 0x7d58f0 / 0x7d5b79 ===')
calls=json.load(open('_r212/r4_calls.json'))['calls']
print(' 0x7d58f0 <-',calls.get('0x7d58f0'),' 0x7d5b79 <-',calls.get('0x7d5b79'))
d2,k2,s2,t2=cfg(0x7d58f0)
print(' 0x7d58f0 body=%dB ins=%d tails=%s'%(s2,len(d2),t2[:3]))
for a in k2[:12]: print('   %08x %-9s %s'%(a,d2[a].mnemonic,d2[a].op_str))
print('=== 0x7d9729 / 0x7d10c2 heads ===')
for va in (0x7d9729,0x7d10c2):
    dd,kk,ss,tt=cfg(va); print(' %08x body=%dB ins=%d tails=%s'%(va,ss,len(dd),tt[:3]))
    for a in kk[:10]: print('   %08x %-9s %s'%(a,dd[a].mnemonic,dd[a].op_str))
print('=== 0x87cc38 upper bound check ===', hex(0x87cba8+18*8), 'tail bytes:',R[X.r2o(0x87cc38):X.r2o(0x87cc38)+16].hex())
