# -*- coding: utf-8 -*-
"""R212 口径定稿：E8 裸扫 vs 对齐链校验；函数入口有效性；全部目标函数定体"""
import sys,struct,json
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']

def aligned_prev(site,win=32):
    """返回紧邻 site 前、且端到端恰好落到 site 的指令列表（对齐链），找不到返回 []"""
    for st in range(site-1, max(site-win,lo)-1, -1):
        ins=list(X.md_d.disasm(R[X.r2o(st):X.r2o(site)+16],st))
        if not ins: continue
        ch=[i for i in ins if i.address+i.size<=site]
        if ch and ch[-1].address+ch[-1].size==site and ch[0].address==st:
            return ch
    return []

def raw_e8(target):
    pat=b'\xe8'+struct.pack('<i',target-(0))  # 占位，不用
    out=[]
    tgt=target
    o=lo
    seg=R[X.r2o(lo):X.r2o(hi)]
    i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg):
            rel=struct.unpack_from('<i',seg,i+1)[0]
            site=lo+i
            if (site+5+rel)&0xffffffff==tgt or site+5+rel==tgt:
                out.append(site)
        i+=1
    return out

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

TG=[('__setmbcp',0x7d3482),('cp_selector',0x7d362f),('cp2lcid',0x7d3679),('mbcp_clear',0x7d36ac),
    ('__setmbcp_aux',0x7d36d5),('mbcp_guard',0x7d386a),('__setenvp',0x7d5ac0),('__setargv',0x7d5b79),
    ('fatal_print',0x7d5f31),('__amsg_exit',0x7cd917),('_exit_core',0x7cbe1c),('seh_probe',0x7dc1aa),
    ('calloc_wrap',0x7c9430),('alloc_a',0x7d3374),('_initterm',0x7cbdaf)]
print('%-14s %-9s %-6s %-5s %-5s %s'%('name','va','bodyB','ins','ret','callers raw/aligned'))
res={}
C=json.load(open('_r212/r4_calls.json'))['calls']
for nm,va in TG:
    v=walk(va); ks=sorted(v)
    sz=ks[-1]+v[ks[-1]].size-va
    rets=sum(1 for a in ks if v[a].mnemonic.startswith('ret'))
    raw=raw_e8(va)
    al=[s for s in raw if aligned_prev(s)]
    print('%-14s %08x %-6d %-5d %-5d %d / %d  %s'%(nm,va,sz,len(v),rets,len(raw),len(al),
          ' '.join('%08x'%s for s in al[:8])))
    res[nm]={'va':va,'body':sz,'ins':len(v),'ret':rets,'raw':raw,'aligned':al}
json.dump(res,open('_r212/r35_align.json','w'),indent=1)
print()
print('== 原始 E8 命中但非对齐（假阳性）==')
for nm,d in res.items():
    fp=[s for s in d['raw'] if s not in d['aligned']]
    if fp: print('  %-14s %s'%(nm,' '.join('%08x'%s for s in fp)))
print()
print('== 0x6be0cb 所属函数入口（对齐链证实 WinMain 0x6bb9a0 覆盖）==')
v=walk(0x6bb9a0)
print('  WinMain ins=%d sum_bytes=%d covers 0x6be0cb=%s 0x6be14e=%s'%(len(v),sum(v[a].size for a in v),0x6be0cb in v,0x6be14e in v))
print('  0x6be0cb 对齐链前 2 条:',['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in aligned_prev(0x6be0cb)[-2:]])
