# -*- coding: utf-8 -*-
import sys,struct,re,json
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
C=json.load(open('_r212/r4_calls.json'))['calls']
def walk(start,limit=60000):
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
# 0x7d5b0e 的调用链：谁 call 进入 0x7d5xxx 区域且能到达它
cands=[int(k,16) for k in C if 0x7d5000<=int(k,16)<=0x7d5c20]
print('call targets in window:',[hex(c) for c in sorted(cands)][:20])
for c in sorted(cands):
    v=walk(c)
    if 0x7d5b0e in v: print('  -> %08x covers 0x7d5b0e ; body end %08x ins=%d'%(c,sorted(v)[-1],len(v))); break
else:
    print('  none covers; trying 0x7d5af2 block owner via back-scan')
    a=0x7d5af2
    # 线性反查：向前找 55 8bec 且其后线性解码能连续到 0x7d5af2（无 ret 中断）
    for back in range(0x7d5af2-1, 0x7d5000, -1):
        o=X.r2o(back)
        if R[o:o+3]!=b'\x55\x8b\xec': continue
        ins=list(X.md_d.disasm(R[o:X.r2o(0x7d5b50)],back))
        addrs=[i.address for i in ins]
        if 0x7d5af2 in addrs:
            rets=[i.address for i in ins if i.mnemonic.startswith('ret') and i.address<0x7d5af2]
            if not rets:
                print('  linear-contiguous host=%08x (no ret before site)'%back)
                print('  body head:',[ '%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins[:6]])
                print('  total linear to 0x7d5b50:',len(ins))
                break
