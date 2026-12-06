# -*- coding: utf-8 -*-
# 主会话：构造表的周期结构（O3 精确化）
import pefile,struct,hashlib
from collections import defaultdict,Counter
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
DL,DH=0x7e1000,0xc00000
def parse(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def sig(ins):
    tok=[]
    for i in ins:
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                t.append('D' if (m.base==0 and m.index==0 and DL<=m.disp<DH) else 'M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm
                t.append('D' if DL<=v<DH else ('K%x'%v if 0x401000<=v<0x7e1000 else 'I%x'%v))
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:12]
S={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    S[k]=sig(parse(s,e))
# period search: smallest P such that sig[k]==sig[k+P] for >=90% of valid k
best=None
for P in range(2,400):
    ok=sum(1 for k in range(1,tbln-P) if S[k]==S[k+P]); tot=tbln-1-P
    r=ok/tot
    if best is None or r>best[1]: best=(P,r,ok,tot)
print("best single period: P=%d match=%.4f (%d/%d)"%best)
# print top 8 periods
res=sorted(((sum(1 for k in range(1,tbln-P) if S[k]==S[k+P])/(tbln-1-P),P) for P in range(2,400)),reverse=True)[:8]
print("top periods:",[("P=%d"%p,"%.4f"%r) for r,p in res])
# with best P, show the per-offset signature for one period
P=best[0]
print("=== period P=%d: signature per offset 0..P-1 (using base k0=100 block) ==="%P)
k0=100*P if 100*P< tbln-P else P
for off in range(P):
    k=k0+off
    if k>=tbln-1: break
    print("  off %3d  idx %4d  0x%08x  %s"%(off,k,E[k],S[k]))
