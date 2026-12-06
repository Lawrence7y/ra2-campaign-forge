# -*- coding: utf-8 -*-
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
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:8]
INFO={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    INFO[k]=(s,e-s,sig(parse(s,e)))
UNIT=['1c653082','66a9ac4d','66a9ac4d','d9404a93','d9404a93','d9404a93','d537233f','952b2a35','180ff474','5a23253f','f56efa76','74f05d1b','e18c6cc5']
heads=[k for k in range(1,tbln) if INFO[k][2]==UNIT[0]]
print("unit heads (sig A):",len(heads))
ok=0; bad=[]
for h in heads:
    seq=[INFO[h+j][2] if h+j in INFO else 'OOR' for j in range(13)]
    if seq==UNIT: ok+=1
    else: bad.append((h,seq))
print("strict 13-sequence match: %d / %d"%(ok,len(heads)))
print("mismatches:",len(bad))
for h,seq in bad[:6]: print("   head %d -> %s"%(h,seq))
# unit coverage: every index 1..3944 in a unit?
cov={}
for h in heads:
    for j in range(13):
        if h+j in INFO: cov[h+j]=h
print("indices covered by units:",len(cov),"/",tbln-1)
left=[k for k in range(1,tbln) if k not in cov]
print("indices OUTSIDE any unit:",len(left))
print("  first 60:",left[:60])
lsig=Counter(INFO[k][2] for k in left)
print("  their sig classes:",lsig.most_common(12))
# distinct sig in leftovers
print("=== leftover index runs (consecutive) ===")
runs=[]; 
for k in left:
    if runs and runs[-1][1]==k-1: runs[-1][1]=k
    else: runs.append([k,k])
print("  run count:",len(runs))
for a,b in runs[:40]: print("   %d..%d (%d)  0x%08x..0x%08x"%(a,b,b-a+1,E[a],E[b]))
