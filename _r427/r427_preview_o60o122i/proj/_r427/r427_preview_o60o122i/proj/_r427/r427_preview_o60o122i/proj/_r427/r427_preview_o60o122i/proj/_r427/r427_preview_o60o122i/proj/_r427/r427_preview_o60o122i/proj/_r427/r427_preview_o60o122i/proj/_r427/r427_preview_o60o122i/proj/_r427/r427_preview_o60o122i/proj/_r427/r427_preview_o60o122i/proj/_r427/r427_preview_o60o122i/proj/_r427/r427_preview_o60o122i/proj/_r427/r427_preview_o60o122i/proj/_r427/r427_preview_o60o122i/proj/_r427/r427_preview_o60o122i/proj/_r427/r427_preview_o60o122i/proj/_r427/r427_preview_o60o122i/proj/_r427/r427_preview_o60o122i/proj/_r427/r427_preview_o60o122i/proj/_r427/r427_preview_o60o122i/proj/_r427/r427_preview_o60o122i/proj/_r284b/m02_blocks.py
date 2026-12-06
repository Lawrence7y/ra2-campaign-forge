#!/usr/bin/env python3
# R284 m02: enumerate all registration blocks in 0x532150 and resolve vtable RTTI names.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return roff+(rva-sva)
    return None
def sec(va):
    o=va2off(va)
    if o is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def rd(va,n=4):
    o=va2off(va)
    return d[o:o+n] if o is not None else b''
def dw(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def cstr(va,maxn=96):
    o=va2off(va)
    if o is None: return None
    b=d[o:o+maxn].split(b'\0')[0]
    return b.decode('latin1')
def rtti(vt):
    col=dw(vt-4)
    if col is None or not (0x7e1000<=col<0x812000): return None,None,None
    if sec(col)!='.rdata': return None,None,None
    ptd=dw(col+12); pchd=dw(col+16)
    name=cstr(ptd+8) if ptd else None
    nbase=None
    if pchd: nbase=dw(pchd+8)
    return col,name,nbase

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
START=0x532150; END=0x533d1e
code=d[va2off(START):va2off(END)]
ins=list(md.disasm(code, START))
print("sha256",hashlib.sha256(d).hexdigest()[:16],"insns",len(ins))
regs=[]
for i,x in enumerate(ins):
    if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
        try: imm=int(x.op_str.split(', ')[1],16)
        except: continue
        if sec(imm)=='.rdata':
            col,name,nb=rtti(imm)
            regs.append((x.address,imm,col,name,nb))
print("=== mov [eax],vt sites: %d ==="%len(regs))
for a,vt,col,name,nb in regs:
    # find preceding push size feeding 0x7c8e17
    size=None
    for j in range(max(0,i-12),0,-1):
        pass
    print("  site %08x vt %08x COL %s name %s nbase %s"%(a,vt,("%08x"%col) if col else "--",name,nb))
names=[r[3] for r in regs]
print("distinct vt",len(set(r[1] for r in regs)),"distinct names",len(set(n for n in names if n)),"unknown",sum(1 for n in names if not n))
from collections import Counter
for n,c in Counter(names).most_common():
    if c>1: print("  DUP",c,n)
