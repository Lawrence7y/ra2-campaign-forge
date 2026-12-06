# -*- coding: utf-8 -*-
import sys,struct,hashlib,json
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
res={}
for name,va in [('0x7d3482',0x7d3482),('0x7cd917',0x7cd917),('0x7dc1aa',0x7dc1aa),('0x7c9430',0x7c9430),('0x7d3374',0x7d3374),('0x6be0cb',0x6be0cb)]:
    d,ks,sz,tails,calls=cfg(va)
    rets=sum(1 for a in d if d[a].mnemonic.startswith('ret'))
    print('=== %s  body=%dB ins=%d rets=%d tails=%s'%(name,sz,len(d),rets,tails[:4]))
    print('   calls(%d):'%len(calls),[(hex(a),hex(t) if t else None) for a,t in calls][:14])
    for a in ks[:40]:
        i=d[a]; print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
    if len(ks)>40: print('   ... (%d more)'%(len(ks)-40))
    res[name]={'size':sz,'ins':len(d),'rets':rets,'calls':[[a,t] for a,t in calls]}
json.dump(res,open('_r212/r0.json','w'),indent=1)
