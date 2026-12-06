# -*- coding: utf-8 -*-
import pefile,struct,math,hashlib
from collections import defaultdict,Counter
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def f64(va):
    o=r2o(va); return struct.unpack('<d',data[o:o+8])[0] if o is not None else None
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
RDLO,RDHI=0x7e1000,0x812000   # .rdata (constants live here)
DALO,DAHI=0x812000,0xc00000
def parse(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def split(ins):
    """return (rdata_consts, data_slots, code_calls)"""
    K=[];D=[];C=[]
    for i in ins:
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                d=op.mem.disp
                if RDLO<=d<RDHI: K.append(d)
                elif DALO<=d<DAHI: D.append(d)
        if i.mnemonic=='call' and i.operands and i.operands[0].type==X86_OP_IMM: C.append(i.operands[0].imm)
    return K,D,C
UNIT=['1c653082','66a9ac4d','66a9ac4d','d9404a93','d9404a93','d9404a93','d537233f','952b2a35','180ff474','5a23253f','f56efa76','74f05d1b','e18c6cc5']
def sig(ins):
    tok=[]
    for i in ins:
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                t.append('D' if (m.base==0 and m.index==0 and (RDLO<=m.disp<DAHI)) else 'M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm
                t.append('D' if RDLO<=v<DAHI else ('K%x'%v if 0x401000<=v<RDHI else 'I%x'%v))
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:8]
I={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); I[k]=(s,ins,sig(ins))
heads=[k for k in range(1,tbln) if I[k][2]==UNIT[0] and all(I.get(k+j,(0,0,''))[2]==UNIT[j] for j in range(13))]
print("units:",len(heads))
print("unit heads:",heads[:20],"...")
# per-unit .rdata constant list (index 0..12 -> consts)
print("=== per-unit rdata consts (each unit: consts per idx 1..13) ===")
PARAM=[]
for u,h in enumerate(heads):
    konst=[]
    for j in range(13):
        K,D,C=split(I[h+j][1])
        konst.append(tuple(sorted(set(K))))
    PARAM.append((h,konst))
for h,k in PARAM[:6]:
    print(" unit head %4d 0x%08x"%(h,E[h]))
    for j,c in enumerate(k):
        print("    idx%-2d consts=%s -> %s"%(j+1,[hex(x) for x in c],[ ('%.10g'%f64(x)) for x in c]))
# class units by param signature
cnt=Counter(tuple(p[1]) for p in PARAM)
print("=== distinct unit parameter signatures:",len(cnt))
for sig_,n in cnt.most_common(8):
    ex=[h for h,k in PARAM if tuple(k)==sig_][:6]
    print("  n=%3d  heads %s"%(n,ex))
# set of .rdata consts used across units
allc=Counter()
for h,k in PARAM:
    for c in k:
        for x in c: allc[x]+=1
print("=== distinct .rdata consts used by units:",len(allc))
for x,n in sorted(allc.items(), key=lambda t:-t[1]):
    print("   0x%08x n=%3d  f64=%r"%(x,n,f64(x)))
