# -*- coding: utf-8 -*-
# 252 个单元：除槽地址与 .rdata 常量副本地址外，数值是否全等？
import pefile,struct,hashlib
from collections import Counter,defaultdict
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def f64at(va):
    o=r2o(va)
    if o is None: return None
    return struct.unpack('<d',data[o:o+8])[0]
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
RDLO,RDHI=0x7e1000,0x812000
DALO,DAHI=0x812000,0xc00000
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
                t.append('D' if (m.base==0 and m.index==0 and RDLO<=m.disp<DAHI) else 'M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm; t.append('D' if RDLO<=v<DAHI else ('K%x'%v if 0x401000<=v<RDHI else 'I%x'%v))
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return '|'.join(tok)
UNIT=[None]
I={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); I[k]=(s,ins,sig(ins))
UNIT=[hashlib.sha256(I[1+j][2].encode()).hexdigest()[:8] for j in range(13)]
heads=[k for k in range(1,tbln) if I[k][2]==I[1][2] and all(I.get(k+j,(0,0,''))[2]==I[1+j][2] for j in range(13))]
print("units:",len(heads))
def consts_and_slots(ins):
    K=[];D=[]
    for i in ins:
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                d=op.mem.disp
                if RDLO<=d<RDHI: K.append(d)
                elif DALO<=d<DAHI: D.append(d)
    return K,D
# per unit: value sequence of rdata consts (in instruction order)
print("=== per-unit .rdata const VALUE sequence (idx1..13) ===")
sigvals=defaultdict(list)
for h in heads:
    seq=[]
    for j in range(13):
        K,D=consts_and_slots(I[h+j][1])
        seq.append(tuple(f64at(x) for x in K))
    sigvals[tuple(seq)].append(h)
print("distinct const-value sequences:",len(sigvals))
for s,hs in sorted(sigvals.items(), key=lambda t:-len(t[1]))[:6]:
    print("  n=%3d heads %s"%(len(hs),hs[:6]))
    for j,c in enumerate(s):
        if c: print("     idx%-2d vals %s"%(j+1,c))
# how many distinct rdata const ADDRESSES are referenced overall, and their value multiset
addrs=defaultdict(list)
for h in heads:
    for j in range(13):
        K,D=consts_and_slots(I[h+j][1])
        for x in K: addrs[x].append(h)
print("=== distinct .rdata const addresses referenced by units: %d"%len(addrs))
byval=defaultdict(list)
for a in addrs: byval[f64at(a)].append(a)
for v in sorted(byval, key=lambda x:(x is None, x)):
    print("   value %-22r  n_addr=%2d  addrs=%s"%(v,len(byval[v]),[hex(x) for x in sorted(byval[v])[:8]]))
