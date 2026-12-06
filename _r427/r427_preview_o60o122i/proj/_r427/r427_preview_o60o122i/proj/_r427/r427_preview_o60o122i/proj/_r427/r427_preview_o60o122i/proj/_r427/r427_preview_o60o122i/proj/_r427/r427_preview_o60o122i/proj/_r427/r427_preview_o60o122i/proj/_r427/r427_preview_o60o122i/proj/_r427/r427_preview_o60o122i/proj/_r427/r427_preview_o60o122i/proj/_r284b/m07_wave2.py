#!/usr/bin/env python3
# R284 m07: second registration wave 0x533360..0x533c60 - full text + unit structure.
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
S,E=0x533360,0x533c60
ins=list(md.disasm(d[va2off(S):va2off(E)], S))
print("sha256",hashlib.sha256(d).hexdigest()[:16],"insns",len(ins))
for x in ins:
    extra=''
    # annotate absolute operands
    for tok in x.op_str.replace('[',' ').replace(']',' ').replace(',',' ').split():
        if tok.startswith('0x') and len(tok)>6:
            v=int(tok,16)
            if sec(v)=='.rdata':
                s=cstr(v,48) if v>=0x7e1000 else None
                if s: extra+=' <%s>'%s
                else: extra+=' <rdata %s>'%(rtti(v) or '')
    print("%08x %-22s %-10s %-40s%s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str,extra))
