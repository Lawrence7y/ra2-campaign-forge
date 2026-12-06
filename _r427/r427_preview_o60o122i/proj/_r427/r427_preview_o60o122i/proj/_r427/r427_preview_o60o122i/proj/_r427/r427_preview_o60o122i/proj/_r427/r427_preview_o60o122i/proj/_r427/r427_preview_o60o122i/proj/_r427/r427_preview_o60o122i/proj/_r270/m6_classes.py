# -*- coding: utf-8 -*-
# 3944 ctor entries -> normalize data-address operands -> byte-level equivalence classes
import pefile, struct, hashlib, sys
from collections import defaultdict
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
    return None
def sec_of(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+vs: return n
    return '?'
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
DATALO,DATAHI=0x7e1000,0xc00000   # .rdata + .data + bss = all non-code image data
def norm(entry, end):
    o=r2o(entry); toks=[]
    if o is None: return ('<nomap>',0,0)
    ln=min(end-entry,0x4000)
    n=0
    for i in md.disasm(data[o:o+ln],entry):
        n+=1
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                d=m.disp
                if m.base==0 and m.index==0 and DATALO<=d<DATAHI:
                    t.append('D')            # data slot, address erased
                elif m.base==0 and m.index!=0 and DATALO<=(m.disp)&0xffffffff and m.disp==0:
                    t.append('TAB')
                else:
                    t.append('m%s%s%s'%(m.base,m.index,m.scale))
            elif op.type==X86_OP_IMM:
                v=op.imm
                if DATALO<=v<DATAHI: t.append('D')
                elif 0x401000<=v<0x7e1000: t.append('C%x'%v)   # code target kept
                else: t.append('i%x'%v)
            elif op.type==X86_OP_REG: t.append('r%d'%op.reg)
            else: t.append('?')
        toks.append(' '.join(t))
        if i.mnemonic.startswith('ret'): break
    b='|'.join(toks).encode()
    return (hashlib.sha256(b).hexdigest()[:16], n, len(b))
cls=defaultdict(list)
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    h,n,nb=norm(s,e)
    cls[(h,n,nb)].append(k)
print("entries:",tbln-1,"distinct classes:",len(cls))
sizes=sorted(((len(v),k) for k,v in cls.items()),reverse=True)
print("=== class size distribution (top 25) ===")
for cnt,(h,n,nb) in sizes[:25]:
    ex=cls[(h,n,nb)][:8]
    print("  n=%3d  nins=%3d  hash=%s  first idx %s"%(cnt,n,h,ex))
print("=== singleton classes:",sum(1 for c,_ in sizes if c==1))
print("=== total instances covered by top class:",sizes[0][0])
