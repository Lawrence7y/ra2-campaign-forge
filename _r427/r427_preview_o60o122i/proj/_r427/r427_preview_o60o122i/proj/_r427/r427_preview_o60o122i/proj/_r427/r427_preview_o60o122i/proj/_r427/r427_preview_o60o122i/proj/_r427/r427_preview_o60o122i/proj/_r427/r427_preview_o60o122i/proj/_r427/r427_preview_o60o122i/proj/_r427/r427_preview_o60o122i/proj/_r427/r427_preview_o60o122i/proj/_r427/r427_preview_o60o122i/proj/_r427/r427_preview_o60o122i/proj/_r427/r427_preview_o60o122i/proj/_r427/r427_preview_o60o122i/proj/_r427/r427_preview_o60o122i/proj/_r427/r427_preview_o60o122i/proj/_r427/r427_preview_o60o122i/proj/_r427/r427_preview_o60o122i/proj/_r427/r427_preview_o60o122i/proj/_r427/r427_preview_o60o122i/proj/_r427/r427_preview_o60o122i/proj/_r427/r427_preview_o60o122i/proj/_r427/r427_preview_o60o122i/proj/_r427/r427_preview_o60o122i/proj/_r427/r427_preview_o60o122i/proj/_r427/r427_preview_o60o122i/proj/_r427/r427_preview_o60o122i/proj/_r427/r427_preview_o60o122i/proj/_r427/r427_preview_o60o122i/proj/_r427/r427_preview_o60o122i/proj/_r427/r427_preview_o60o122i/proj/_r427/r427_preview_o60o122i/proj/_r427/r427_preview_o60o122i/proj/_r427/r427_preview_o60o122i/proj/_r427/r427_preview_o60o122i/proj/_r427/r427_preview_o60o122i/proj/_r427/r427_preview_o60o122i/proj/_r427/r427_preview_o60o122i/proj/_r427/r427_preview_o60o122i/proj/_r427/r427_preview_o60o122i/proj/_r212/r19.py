# -*- coding: utf-8 -*-
"""R212: __amsg_exit(0x7cd917) 与 fatal(0x7d5f31) 全站点 -> 错误码映射（按 CFG 对齐，不用裸回退）"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
calls=json.load(open('_r212/r4_calls.json'))['calls']
defcfg={}
def cfg(start,limit=20000):
    if start in defcfg: return defcfg[start]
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
    defcfg[start]=done; return done
def enclosing(site):
    # 从 site 向前找最近的 SEH 序言 或 55 8bec 且能覆盖 site 的函数入口
    for back in range(site-1, max(site-0x6000, lo), -1):
        for pat in (b'\x55\x8b\xec', b'\x6a\xff\x68'):
            o=X.r2o(back)
            if o is None: continue
            if R[o:o+3]==pat:
                d=cfg(back)
                if site in d: return back,d
    return None,None
def prev_ins(d,site,k=3):
    ks=sorted(d); i=ks.index(site); return [d[a] for a in ks[max(0,i-k):i]]
msg={}
for k in range(18):
    b=0x87cba8+8*k; c,p=struct.unpack_from('<II',R,X.r2o(b))
    msg[c]=X.cstr_at(p,60) if p else ''
for fname,tgt in (('__amsg_exit',0x7cd917),('fatal_print',0x7d5f31)):
    sites=calls.get(hex(tgt),[])
    print('== %s(0x%x) sites=%d =='%(fname,tgt,len(sites)))
    for s in sites:
        ent,d=enclosing(s)
        pv=prev_ins(d,s,3) if d else []
        code=None
        for i in reversed(pv):
            if i.mnemonic=='push' and i.op_str.startswith('0x'):
                code=int(i.op_str,16); break
        print('  %08x host=%s code=%s(%s) | %s'%(s,hex(ent) if ent else '?',code,msg.get(code,'')[:34].replace('\r\n','/'),
              ' ; '.join('%s %s'%(i.mnemonic,i.op_str) for i in pv)))
print('== push 9 sites (R6009 environment) anywhere called into amsg/fatal ==')
for c in (0x7cd917,0x7d5f31,0x7cd9f5):
    print('  target %08x'%c, calls.get(hex(c)))
