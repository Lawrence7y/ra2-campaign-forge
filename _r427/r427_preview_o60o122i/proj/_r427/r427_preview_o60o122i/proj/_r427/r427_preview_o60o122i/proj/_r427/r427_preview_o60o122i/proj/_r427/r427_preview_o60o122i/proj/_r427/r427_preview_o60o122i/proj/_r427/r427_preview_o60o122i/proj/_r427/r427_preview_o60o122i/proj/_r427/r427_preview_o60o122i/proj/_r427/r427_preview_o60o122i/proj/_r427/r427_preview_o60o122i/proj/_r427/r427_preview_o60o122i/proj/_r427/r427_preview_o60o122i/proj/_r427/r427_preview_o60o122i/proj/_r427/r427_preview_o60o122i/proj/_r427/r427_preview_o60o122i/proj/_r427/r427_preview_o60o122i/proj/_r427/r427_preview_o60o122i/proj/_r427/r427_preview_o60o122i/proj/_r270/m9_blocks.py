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
def sig(ins,erase=True):
    tok=[]
    for i in ins:
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                t.append('D' if (erase and m.base==0 and m.index==0 and DL<=m.disp<DH) else 'M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm
                t.append('D' if (erase and DL<=v<DH) else ('K%x'%v if 0x401000<=v<0x7e1000 else 'I%x'%v))
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:8]
def slots(ins):
    w=[]
    for i in ins:
        if not i.operands: continue
        d=i.operands[0]
        if d.type==X86_OP_MEM and d.mem.base==0 and d.mem.index==0 and DL<=d.mem.disp<DH:
            if i.mnemonic.startswith(('fst','fist')) or i.mnemonic.startswith('mov'): w.append(d.mem.disp)
    return w
INFO={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); INFO[k]=(s,e-s,sig(ins),slots(ins),len(ins))
# compact table k=1..200
print("idx entry    size nins sig      slots")
for k in range(1,201):
    s,sz,g,sl,n=INFO[k]
    print("%4d 0x%08x %4d %3d %s %s"%(k,s,sz,n,g,' '.join('%08x'%x for x in sl)))
