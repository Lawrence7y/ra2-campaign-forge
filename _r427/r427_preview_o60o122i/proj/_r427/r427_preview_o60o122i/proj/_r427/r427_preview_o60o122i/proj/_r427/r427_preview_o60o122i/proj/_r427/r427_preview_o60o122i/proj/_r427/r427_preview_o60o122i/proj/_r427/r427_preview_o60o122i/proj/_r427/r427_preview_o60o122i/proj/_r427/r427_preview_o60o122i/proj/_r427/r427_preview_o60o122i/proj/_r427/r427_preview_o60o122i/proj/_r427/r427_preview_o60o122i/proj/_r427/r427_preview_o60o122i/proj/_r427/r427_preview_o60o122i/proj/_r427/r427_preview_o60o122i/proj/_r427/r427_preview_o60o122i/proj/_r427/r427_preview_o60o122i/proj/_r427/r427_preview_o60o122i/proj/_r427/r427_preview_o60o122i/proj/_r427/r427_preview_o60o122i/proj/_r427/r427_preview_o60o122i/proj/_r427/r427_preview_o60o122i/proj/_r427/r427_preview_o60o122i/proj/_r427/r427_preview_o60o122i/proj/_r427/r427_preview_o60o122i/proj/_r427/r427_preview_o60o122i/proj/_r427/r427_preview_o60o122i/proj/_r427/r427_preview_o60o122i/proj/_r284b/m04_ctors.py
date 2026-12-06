#!/usr/bin/env python3
# R284 m04: the 14 candidate ctor addresses - bodies + caller census.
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
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
TEXT=(0x401000,0x7e038d)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
# full-.text linear scan with disasm_lite, record every call rel32 target -> site
tstart,tend=TEXT
code=d[va2off(tstart):va2off(tstart)+(tend-tstart)]
callers={}
tm=Cs(CS_ARCH_X86,CS_MODE_32)
n=0
for off,size,mnem,ops in tm.disasm_lite(code,tstart):
    n+=1
    if mnem=='call' and ops.startswith('0x'):
        t=int(ops,16)
        callers.setdefault(t,[]).append(off)
print("scanned insns",n)
CTORS=[0x535c00,0x535fc0,0x5360b0,0x5361a0,0x536290,0x537b40,0x537dd0,0x537e70,0x537f10,0x538780,0x5387d0,0x5388a0,0x538980,0x533d20]
for c in CTORS:
    print("=== %08x callers(e8/rel)=%s ==="%(c,[hex(x) for x in callers.get(c,[])]))
    o=va2off(c)
    ins=list(md.disasm(d[o:o+0x60], c))
    for x in ins[:14]:
        print("   %08x %-20s %s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
        if x.mnemonic.startswith('ret'): break
