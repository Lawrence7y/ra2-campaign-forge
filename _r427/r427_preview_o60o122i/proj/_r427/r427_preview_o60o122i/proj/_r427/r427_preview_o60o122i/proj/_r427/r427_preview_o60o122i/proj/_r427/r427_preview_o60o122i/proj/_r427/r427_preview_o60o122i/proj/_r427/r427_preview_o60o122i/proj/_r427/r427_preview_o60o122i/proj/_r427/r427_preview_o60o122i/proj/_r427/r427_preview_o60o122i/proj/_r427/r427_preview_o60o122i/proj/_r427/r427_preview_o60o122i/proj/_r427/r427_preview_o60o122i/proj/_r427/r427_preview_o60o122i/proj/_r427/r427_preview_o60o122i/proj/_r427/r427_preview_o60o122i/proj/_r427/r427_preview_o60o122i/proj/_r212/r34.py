# -*- coding: utf-8 -*-
"""R212: __setenvp 0x7d5ac0 / __setargv 0x7d5b79 定体 + R6009/R6008 咬合 + R211 定名订正复算"""
import sys,struct,json
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
C=json.load(open('_r212/r4_calls.json'))['calls']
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
for nm,ent in (('__setenvp?',0x7d5ac0),('__setargv?',0x7d5b79),('__setmbcp_gate',0x7d386a),('__setmbcp',0x7d3482)):
    v=walk(ent); ks=sorted(v)
    rets=sum(1 for a in ks if v[a].mnemonic.startswith('ret'))
    print('%s 0x%08x body=%dB ins=%d ret=%d end=%08x callers=%s'%(nm,ent,ks[-1]+v[ks[-1]].size-ent,len(v),rets,ks[-1],C.get(hex(ent))))
print()
print('R6009 消息 =',X.cstr_at(0x7f9b94,50).replace('\r\n','/'))
print('R6008 消息 =',X.cstr_at(0x7f9bc0,50).replace('\r\n','/'))
print('R6024 消息 =',X.cstr_at(0x7f9a8c,60).replace('\r\n','/'))
print('0x7c97b0 push 0x18 -> amsg_exit；站点宿主:')
def host(site,span=0x6000):
    for back in range(site-1,max(site-span,lo),-1):
        o=X.r2o(back)
        if R[o:o+3]==b'\x55\x8b\xec':
            v=walk(back)
            if site in v: return back, v
    return None,None
for s in (0x7c97b2,0x7cb38a,0x7d1460,0x7d3180,0x7d7ed4,0x7dabe8):
    h,v=host(s)
    if h:
        ks=sorted(v); print('  %08x host=%08x body=%dB ins=%d'%(s,h,ks[-1]+v[ks[-1]].size-h,len(v)))
    else: print('  %08x host=? (SEH 序言或跨函数)'%s)
