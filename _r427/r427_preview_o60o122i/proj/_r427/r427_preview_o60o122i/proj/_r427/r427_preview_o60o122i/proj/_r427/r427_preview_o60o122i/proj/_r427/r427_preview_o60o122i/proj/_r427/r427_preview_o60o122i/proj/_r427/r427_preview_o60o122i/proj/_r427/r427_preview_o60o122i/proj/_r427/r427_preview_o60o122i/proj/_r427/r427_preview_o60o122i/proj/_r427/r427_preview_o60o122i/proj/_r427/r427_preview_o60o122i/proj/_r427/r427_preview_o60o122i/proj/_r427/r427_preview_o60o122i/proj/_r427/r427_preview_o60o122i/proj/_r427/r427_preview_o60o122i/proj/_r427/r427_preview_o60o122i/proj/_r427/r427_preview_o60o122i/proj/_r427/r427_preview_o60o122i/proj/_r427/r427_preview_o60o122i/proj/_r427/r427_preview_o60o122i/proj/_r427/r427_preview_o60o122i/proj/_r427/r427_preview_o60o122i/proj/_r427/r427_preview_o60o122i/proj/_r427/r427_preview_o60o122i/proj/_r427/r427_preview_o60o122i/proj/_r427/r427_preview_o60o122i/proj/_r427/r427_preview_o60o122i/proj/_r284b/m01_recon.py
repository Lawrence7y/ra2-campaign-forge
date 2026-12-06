#!/usr/bin/env python3
# R284 m01 recon: 0x7eb84c vtable/RTTI + five registration blocks at 0x533147 etc.
import struct, hashlib, io, sys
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
def sec(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def rd(va,n=4): return d[va2off(va):va2off(va)+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
print("sha256", hashlib.sha256(d).hexdigest()[:16], len(d))
print("== vtable at 0x7eb84c: slots until first non-.text ==")
va=0x7eb84c; slots=[]
while sec(dw(va))=='.text' :
    slots.append((va,dw(va))); va+=4
for a,t in slots: print("  +0x%02x slot%-2d %08x"%(a-0x7eb84c,len(slots)-1,t))
print("  COL dword before vtable 0x7eb848 =",hex(dw(0x7eb848)),"sec",sec(dw(0x7eb848)))
print("  after vtable 0x%08x = %08x sec %s"%(va,dw(va),sec(dw(va))))
print("== RTTI chain ==")
col=0x7eb848
c=col-4  # TypeDescriptor ptr at COL-4 when no multiple inheritance
print("  assumed COL=%08x  sig @COL-4=%08x"%(col,dw(col-4)))
td=dw(col-4)
print("  TD=%08x sec=%s"%(td,sec(td)))
print("  TD raw 24:",rd(td,24).hex())
print("  TD name:",repr(rd(td+8,40).split(b'\0')[0]))
print("  pType=%08x"%(dw(col+4) if sec(dw(col+4)) else 0))
print("== five registration sites: 40 insn window before each site ==")
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
for site in (0x533147,0x5331bb,0x53322f,0x5332a3,0x533317):
    o=va2off(site-0x90)
    code=d[o:va2off(site)+0x10]
    print("--- site %08x"%site)
    n=0
    for ins in md.disasm(code, site-0x90):
        mark='>>' if ins.address==site else '  '
        print("   %s %08x %-24s %s %s"%(mark,ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
        if ins.address>=site: n+=1
        if n>=8: break
