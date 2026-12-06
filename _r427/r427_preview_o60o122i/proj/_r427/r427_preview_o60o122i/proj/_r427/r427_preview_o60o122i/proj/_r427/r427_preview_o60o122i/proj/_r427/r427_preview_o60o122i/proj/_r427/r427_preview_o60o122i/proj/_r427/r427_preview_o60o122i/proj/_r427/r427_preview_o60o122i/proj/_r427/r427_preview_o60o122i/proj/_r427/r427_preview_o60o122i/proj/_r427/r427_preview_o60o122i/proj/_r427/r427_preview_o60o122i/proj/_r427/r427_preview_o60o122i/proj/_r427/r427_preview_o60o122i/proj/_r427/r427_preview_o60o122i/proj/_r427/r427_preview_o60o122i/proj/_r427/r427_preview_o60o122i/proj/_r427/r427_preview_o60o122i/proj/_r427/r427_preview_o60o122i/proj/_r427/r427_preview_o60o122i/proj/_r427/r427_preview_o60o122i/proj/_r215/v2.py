# -*- coding: utf-8 -*-
"""R215 v2：三回调逐条反汇编 + 关键 helper 定体 + 槽普查（0xb782a4/a8/ac/b0 等）"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
    return None
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn overflow')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==2 and lo<=t.imm<hi: work.append(t.imm)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
def dump(name,ent):
    G=cfg(ent)
    print('#### %s 0x%x  n=%d bytes=%d'%(name,ent,len(G),sum(i.size for i in G)))
    for i in G:
        print('%08x  %-30s %s'%(i.address,i.mnemonic+' '+i.op_str,i.bytes.hex()))
    print()
for n,e in (('LC_MONETARY_0x7d6830',0x7d6830),('LC_NUMERIC_0x7d6624',0x7d6624),
            ('LC_TIME_0x7d60b5',0x7d60b5),('sub_0x7d68fb',0x7d68fb),
            ('sub_0x7d6146',0x7d6146),('sub_0x7d6a54',0x7d6a54),
            ('sub_0x7d6494',0x7d6494),('sub_0x7d3374',0x7d3374),
            ('sub_0x7d4bf0',0x7d4bf0)):
    try: dump(n,e)
    except Exception as ex: print('ERR',n,ex)
