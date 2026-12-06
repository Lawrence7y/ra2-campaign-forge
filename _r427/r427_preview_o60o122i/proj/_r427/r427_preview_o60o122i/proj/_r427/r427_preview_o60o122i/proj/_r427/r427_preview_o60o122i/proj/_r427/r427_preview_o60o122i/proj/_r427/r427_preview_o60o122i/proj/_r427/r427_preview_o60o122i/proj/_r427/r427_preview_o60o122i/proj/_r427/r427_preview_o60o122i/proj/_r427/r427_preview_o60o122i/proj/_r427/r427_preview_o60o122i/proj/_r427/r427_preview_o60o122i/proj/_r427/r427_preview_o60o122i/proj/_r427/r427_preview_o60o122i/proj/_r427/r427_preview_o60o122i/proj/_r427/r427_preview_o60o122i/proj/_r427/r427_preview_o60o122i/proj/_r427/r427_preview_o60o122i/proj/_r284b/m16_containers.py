#!/usr/bin/env python3
# R284 m16: the two command containers 0x87f658 and 0x87f680 - ctors, vtables, layouts, 0x538780 real body.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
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
        if sva<=rva<sva+max(vsz,rsz):
            delta=rva-sva
            if delta<rsz: return roff+delta
            return None   # inside virtual size but past raw -> BSS, no file bytes
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=64):
    o=va2off(va)
    if o is None: return None
    try: return d[o:o+n].split(b'\0')[0].decode('ascii')
    except: return None
def rtti(vt):
    if vt is None: return None
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8) or sec(ptd+8)!='.rdata': return None
    return cstr(ptd+8,64)
def imm1(x):
    for op in x.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None
def mem0(x):
    if x.operands and x.operands[0].type==X86_OP_MEM: return x.operands[0].mem
    return None
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
print("sha256",hashlib.sha256(d).hexdigest()[:16])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
print("=== 0x40bd30..0x40be20 (both singletons ctors) ===")
for x in md.disasm(d[va2off(0x40bd30):va2off(0x40be20)],0x40bd30):
    ex=''
    m=mem0(x)
    if m is not None and m.disp>=0x812000 and m.disp<0xC00000: ex=' <abs 0x%x>'%m.disp
    v=imm1(x)
    if v is not None and 0x7e1000<=v<0x812000: ex+=' <%s>'%(rtti(v) if rtti(v) else 'rdata')
    print("%08x %-20s %-9s %-34s%s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str,ex))
print("=== 0x87f658 / 0x87f680 dwords (BSS check) ===")
for base in (0x87f658,0x87f680):
    print("  base %08x sec=%s off=%s"%(base,sec(base),va2off(base)))
print("=== 0x538780 true body [0x538780,0x5387ce) ===")
body=list(md.disasm(d[va2off(0x538780):va2off(0x5387ce)],0x538780))
for x in body: print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
chk("P1 0x538780 real body 27 insns ending ret 4 at 0x5387cd", len(body)==27 and body[-1].address==0x5387cd, "%d insns last %08x"%(len(body),body[-1].address))
chk("P2 0x53878b jl target 0x5387b5 is INSIDE body", any(x.mnemonic=='jl' and '0x5387b5' in x.op_str for x in body))
chk("P3 fast-append uses +0x10 as count and +4 as base", any(x.mnemonic=='mov' and x.op_str=='dword ptr [edx + eax*4], ecx' for x in body) and any(x.op_str=='eax, dword ptr [esi + 0x10]' for x in body))
print("=== 0x5387d0 layout evidence (8-byte elements) ===")
b2=list(md.disasm(d[va2off(0x5387d0):va2off(0x538890)],0x5387d0))
for x in b2: print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
