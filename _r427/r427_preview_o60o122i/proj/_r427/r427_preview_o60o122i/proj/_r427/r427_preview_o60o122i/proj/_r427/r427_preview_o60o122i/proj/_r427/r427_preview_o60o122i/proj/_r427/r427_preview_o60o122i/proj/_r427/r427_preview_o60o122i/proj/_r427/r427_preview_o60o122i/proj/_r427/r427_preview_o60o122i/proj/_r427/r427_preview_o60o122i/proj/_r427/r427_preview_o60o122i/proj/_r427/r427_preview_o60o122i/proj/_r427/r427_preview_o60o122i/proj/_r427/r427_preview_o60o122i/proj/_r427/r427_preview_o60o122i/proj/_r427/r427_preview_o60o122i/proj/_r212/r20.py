# -*- coding: utf-8 -*-
"""R212: 用对齐链法（对每个起点反解，取最后一条正好落在 call 前的指令）取每个 call 的前一条真实指令"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
calls=json.load(open('_r212/r4_calls.json'))['calls']
def align_back(site,win=28):
    """返回以 site 为终点、起点最大的对齐链（[起点, ...])，用 md_d detail 解码"""
    best=None
    for st in range(site-1, max(site-win,0x401000)-1, -1):
        ins=list(X.md_d.disasm(R[X.r2o(st):X.r2o(site)+16],st))
        if not ins: continue
        chain=[]; ok=False
        for i in ins:
            if i.address+i.size<=site: chain.append(i)
            elif i.address==site: ok=True; break
            else: break
        if ok and chain and chain[-1].address+chain[-1].size==site:
            best=chain; break
    return best
msg={}
for k in range(18):
    b=0x87cba8+8*k; c,p=struct.unpack_from('<II',R,X.r2o(b)); msg[c]=X.cstr_at(p,60)
for fname,tgt in (('__amsg_exit',0x7cd917),('fatal',0x7d5f31)):
    print('== %s 0x%x sites=%d =='%(fname,tgt,len(calls.get(hex(tgt),[]))))
    for s in calls.get(hex(tgt),[]):
        ch=align_back(s)
        code=None
        if ch:
            for i in reversed(ch):
                if i.mnemonic in ('push','mov','xor') and i.op_str.startswith('0x'):
                    code=int(i.op_str,16); break
                if i.mnemonic=='push' and i.op_str.startswith('-'):
                    code=int(i.op_str,16); break
        print('  %08x code=%s msg=%s\n     chain: %s'%(s,code and hex(code),(msg.get(code,'') or '')[:46].replace('\r\n','/'),
              ' ; '.join('%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in (ch or []))))
