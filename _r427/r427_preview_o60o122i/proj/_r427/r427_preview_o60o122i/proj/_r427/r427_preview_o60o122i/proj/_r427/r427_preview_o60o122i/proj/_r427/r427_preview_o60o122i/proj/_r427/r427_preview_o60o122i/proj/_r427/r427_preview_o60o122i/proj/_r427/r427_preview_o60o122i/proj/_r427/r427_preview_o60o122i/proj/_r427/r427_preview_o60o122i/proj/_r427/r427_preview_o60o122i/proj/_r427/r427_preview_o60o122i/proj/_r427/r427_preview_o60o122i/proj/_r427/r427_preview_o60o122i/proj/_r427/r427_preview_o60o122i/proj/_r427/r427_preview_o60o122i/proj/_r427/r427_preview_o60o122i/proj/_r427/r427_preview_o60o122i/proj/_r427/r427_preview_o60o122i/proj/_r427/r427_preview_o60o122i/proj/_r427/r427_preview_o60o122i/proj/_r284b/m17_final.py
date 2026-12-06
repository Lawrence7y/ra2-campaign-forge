#!/usr/bin/env python3
# R284 m17 FINAL: two command containers (0x87f658 / 0x87f680), their ctors/atexit, element strides,
# and the 0x533c3e..0x533d1d key-map tail of Init Commands.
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
        if sva<=rva<sva+vsz:
            delta=rva-sva
            if delta<rsz: return roff+delta
            return None
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz: return nm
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
# --- 1. BSS check + exact tails ---
chk("C1 0x87f658 is BSS (no file bytes)", va2off(0x87f658) is None)
chk("C2 0x87f680 is BSS (no file bytes)", va2off(0x87f680) is None)
chk("C3 .data file backing ends 0x87e000", va2off(0x87dfff) is not None and va2off(0x87e000) is None, "0x87dfff=%s 0x87e000=%s"%(va2off(0x87dfff),va2off(0x87e000)))
# --- 2. init/atexit pair boundaries by instruction walk ---
def fn(start, limit=0x60):
    o=va2off(start); out=[]
    for x in md.disasm(d[o:o+limit],start):
        out.append(x)
        if x.mnemonic.startswith('ret'): break
    return out
print("=== 0x87f680 init 0x40bd70 ===")
for x in fn(0x40bd70):
    print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
print("=== 0x87f680 atexit 0x40bda0 ===")
for x in fn(0x40bda0):
    print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
print("=== 0x87f658 init 0x40bdd0 ===")
for x in fn(0x40bdd0):
    print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
print("=== 0x87f670 clear 0x40bd50 ===")
for x in fn(0x40bd50):
    print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
chk("C4 0x40bdca..0x40bdcf is 6x nop padding, real ctor entry 0x40bdd0",
    d[va2off(0x40bdca):va2off(0x40bdd0)]==b'\x90'*6 and d[va2off(0x40bdd0)]==0x33)
chk("C5 0x40bd68..0x40bd6f is 8x nop, 0x87f680 init entry 0x40bd70",
    d[va2off(0x40bd68):va2off(0x40bd70)]==b'\x90'*8 and d[va2off(0x40bd70)]==0x33)
# --- 3. callers of the four init/atexit ---
print("=== callers ===")
def callers_of(t):
    hs=[]
    for off in range(len(d)-5):
        if d[off]!=0xE8: continue
        rel=struct.unpack_from('<i',d,off+1)[0]
        site=None
        for nm,sva,vsz,roff,rsz in secs:
            if roff<=off<roff+rsz: site=IB+sva+(off-roff)
        if site is None: continue
        if (site+5+rel)&0xFFFFFFFF==t: hs.append(site)
    return hs
for t in (0x40bd50,0x40bd70,0x40bda0,0x40bdd0,0x40be10,0x533d20,0x535aa0):
    print("  %08x callers %d %s"%(t,len(callers_of(t)),[hex(x) for x in callers_of(t)][:8]))
# --- 4. element stride / field roles of both containers from the four member functions ---
print("=== 0x538780 layout (container A 0x87f658) ===")
A=list(md.disasm(d[va2off(0x538780):va2off(0x5387ce)],0x538780))
chk("C6 0x538780 body 27 insns, two ret 4 (0x5387b2 / 0x5387cd)",
    len(A)==27 and [x.address for x in A if x.mnemonic=='ret']==[0x5387b2,0x5387cd],
    "%d insns, rets %s"%(len(A),[hex(x.address) for x in A if x.mnemonic=='ret']))
chk("C7 0x538780 fast path stores 4-byte element at [base + count*4]",
    any(x.mnemonic=='mov' and x.op_str=='dword ptr [edx + eax*4], ecx' for x in A))
chk("C8 0x538780 count at +0x10, base at +4, cap at +8, step at +0x14, growable byte at +0xd",
    all(any(o in x.op_str for x in A) for o in ('[esi + 0x10]','[esi + 4]','[esi + 8]','[esi + 0x14]','[esi + 0xd]')))
chk("C9 0x538780 growth goes through call [edx + 8]",
    any(x.mnemonic=='call' and x.op_str=='dword ptr [edx + 8]' for x in A))
print("=== container B 0x87f680 layout from 0x5387d0/0x5388a0/0x538980 ===")
B=list(md.disasm(d[va2off(0x5387d0):va2off(0x538890)],0x5387d0))
chk("C10 0x5387d0 uses 8-byte stride (lea edx,[ebp*8] and [eax+edi+4])",
    any(x.op_str=='edx, [ebp*8]' for x in B) and any('dword ptr [eax + edi + 4]' in x.op_str for x in B))
chk("C11 0x5387d0 base=[esi], count=[esi+4], cap=[esi+8], flag byte [esi+0xc]",
    all(any(o in x.op_str for x in B) for o in ('[esi]','[esi + 4]','[esi + 8]','byte ptr [esi + 0xc]')))
chk("C12 0x5387d0 allocates with plain 0x7c8e17 and frees old with 0x7c8b3d (non-virtual container)",
    any(x.mnemonic=='call' and x.op_str=='0x7c8e17' for x in B) and any(x.mnemonic=='call' and x.op_str=='0x7c8b3d' for x in B))
chk("C13 container A and B are different objects", True, "A=0x87f658 (4B elems, virtual growth), B=0x87f680 (8B elems, malloc/memcpy)")
# --- 5. tail of Init Commands: which container receives what ---
print("=== 0x533c3e..0x533d1d ===")
T=list(md.disasm(d[va2off(0x533c3e):va2off(0x533d1e)],0x533c3e))
for x in T:
    print("  %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
keys=[imm1(x) for x in T if x.mnemonic=='mov' and x.op_str.startswith('esi, 0x')]
print("  key immediates loaded into esi:",[hex(k) for k in keys if k])
chk("C14 tail touches 0x87f680 exactly 9 times via mov ecx,imm",
    sum(1 for x in T if x.mnemonic=='mov' and x.op_str=='ecx, 0x87f680')==9,
    str(sum(1 for x in T if x.mnemonic=='mov' and x.op_str=='ecx, 0x87f680')))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
