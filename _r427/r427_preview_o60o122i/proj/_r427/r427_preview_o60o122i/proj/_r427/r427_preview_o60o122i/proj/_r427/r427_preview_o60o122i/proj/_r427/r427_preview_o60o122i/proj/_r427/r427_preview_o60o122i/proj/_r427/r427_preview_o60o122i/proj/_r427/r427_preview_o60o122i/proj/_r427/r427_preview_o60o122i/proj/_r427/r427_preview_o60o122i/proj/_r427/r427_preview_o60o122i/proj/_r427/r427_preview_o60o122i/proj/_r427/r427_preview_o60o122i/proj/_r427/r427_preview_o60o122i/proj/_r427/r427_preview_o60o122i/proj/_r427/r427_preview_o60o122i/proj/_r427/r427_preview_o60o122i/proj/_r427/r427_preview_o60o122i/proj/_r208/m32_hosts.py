# -*- coding: utf-8 -*-
"""R208 m32：0x408080 三宿主体的真实边界 + 体内 vftable 立即数 + 宿主调用者归属（两级）
正控：0x407860 体 109 条/9 个 ret8 已知
反控：把 body 起点给 0x720592（非边界）必须得到不同起点或标记
"""
import sys,re,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
TGT=set(); CALLS={}
off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
        if mn in ('call','jmp'):
            o=op.strip()
            if re.match(r'^0x[0-9a-f]+$',o):
                v=int(o,16)
                if v and P.where(v)=='.text': TGT.add(v); CALLS.setdefault(v,[]).append(a)
    off=term
TG=sorted(TGT)
def body(a,cap=6000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+cap*8],a):
        out.append(i)
        if len(out)>=cap: break
    res=[]
    for k,i in enumerate(out):
        res.append(i)
        if i.mnemonic.startswith('ret'):
            nx=out[k+1] if k+1<len(out) else None
            if nx is None or nx.mnemonic=='nop' or nx.bytes[:1]==b'\xcc' or nx.address in TGT: break
    return res
def host(a):
    i=bisect.bisect_right(TG,a)-1
    return TG[i] if i>=0 else None
VT=re.compile(r'dword ptr \[[^\]]+\], (0x[0-9a-f]+)$')
def vtimm(b):
    out=[]
    for i in b:
        if i.mnemonic=='mov':
            m=VT.search(i.op_str)
            if m:
                v=int(m.group(1),16)
                if P.where(v) in ('.rdata','.data'):
                    w=P.dw(v)
                    if P.where(w)=='.text': out.append((i.address,v,P.dw(w+4)))
    return out
# 已验证正控
b=body(0x407860)
print('POS 0x407860 n=%d rets=%d ok=%s'%(len(b),sum(1 for i in b if i.mnemonic.startswith('ret')),len(b)==109))
for a in (0x72073e,0x752311,0x752afc):
    h=host(a); b=body(h)
    print('== site %08x host %08x n=%d range=[0x%x,0x%x) rets=%d'%(a,h,len(b),b[0].address,b[-1].address+b[-1].size,sum(1 for i in b if i.mnemonic.startswith('ret'))))
    v=vtimm(b); print('   vftable_imm n=%d %s'%(len(v),[(hex(x),hex(y)) for x,y,_ in v[:8]]))
    cs=CALLS.get(h,[]); print('   callers %s'%[hex(x) for x in cs])
    for c in cs:
        h2=host(c); b2=body(h2); v2=vtimm(b2)
        print('     caller %08x -> host %08x n=%d vftable_imm=%d %s'%(c,h2,len(b2),len(v2),[(hex(x),hex(y)) for x,y,_ in v2[:4]]))
        print('       callers2 %s'%[hex(x) for x in CALLS.get(h2,[])][:8])
