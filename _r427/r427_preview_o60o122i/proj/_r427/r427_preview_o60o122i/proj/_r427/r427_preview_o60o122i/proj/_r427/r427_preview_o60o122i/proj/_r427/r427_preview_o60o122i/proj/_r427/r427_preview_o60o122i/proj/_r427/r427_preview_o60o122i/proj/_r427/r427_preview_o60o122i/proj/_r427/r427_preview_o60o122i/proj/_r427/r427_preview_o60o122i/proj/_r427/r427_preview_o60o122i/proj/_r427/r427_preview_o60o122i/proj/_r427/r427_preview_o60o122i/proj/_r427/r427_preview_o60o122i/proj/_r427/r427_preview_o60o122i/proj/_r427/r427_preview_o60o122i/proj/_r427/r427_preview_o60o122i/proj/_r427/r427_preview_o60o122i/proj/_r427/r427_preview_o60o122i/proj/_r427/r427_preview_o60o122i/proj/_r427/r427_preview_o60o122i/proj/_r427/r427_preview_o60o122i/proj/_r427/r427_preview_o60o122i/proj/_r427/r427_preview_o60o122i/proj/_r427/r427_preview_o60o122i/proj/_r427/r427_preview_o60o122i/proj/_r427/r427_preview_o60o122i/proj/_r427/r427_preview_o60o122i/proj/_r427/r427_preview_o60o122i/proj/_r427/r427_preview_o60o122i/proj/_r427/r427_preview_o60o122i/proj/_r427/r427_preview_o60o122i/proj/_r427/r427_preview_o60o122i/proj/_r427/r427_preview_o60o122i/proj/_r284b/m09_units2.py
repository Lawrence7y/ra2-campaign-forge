#!/usr/bin/env python3
# R284 m09: dump every alloc block (89) with the 10 following insns, compact, to classify shapes.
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
def cstr(va,n=96):
    o=va2off(va)
    if o is None: return None
    return d[o:o+n].split(b'\0')[0].decode('latin1')
def rtti(vt):
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8): return None
    return cstr(ptd+8,64)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)], S))
allocs=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and x.op_str=='0x7c8e17':
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and ins[j].op_str not in ('ebx','esi','edi','eax','ecx','edx','ebp'):
                try: size=int(ins[j].op_str,16)
                except: pass
        allocs.append((x.address,size,i))
print("allocs",len(allocs))
for n,(a_va,sz,i) in enumerate(allocs):
    seq=[]
    for k in range(i+1,min(i+12,len(ins))):
        x=ins[k]
        t="%s %s"%(x.mnemonic,x.op_str)
        # annotate vtable
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
            try:
                v=int(x.op_str.split(', ')[1],16)
                if sec(v)=='.rdata': t+="   <%s>"%(rtti(v) or '?')
            except: pass
        seq.append("%08x %s"%(x.address,t))
    print("%2d alloc %08x size %s"%(n+1,a_va,sz))
    for s in seq[:9]: print("     ",s)
