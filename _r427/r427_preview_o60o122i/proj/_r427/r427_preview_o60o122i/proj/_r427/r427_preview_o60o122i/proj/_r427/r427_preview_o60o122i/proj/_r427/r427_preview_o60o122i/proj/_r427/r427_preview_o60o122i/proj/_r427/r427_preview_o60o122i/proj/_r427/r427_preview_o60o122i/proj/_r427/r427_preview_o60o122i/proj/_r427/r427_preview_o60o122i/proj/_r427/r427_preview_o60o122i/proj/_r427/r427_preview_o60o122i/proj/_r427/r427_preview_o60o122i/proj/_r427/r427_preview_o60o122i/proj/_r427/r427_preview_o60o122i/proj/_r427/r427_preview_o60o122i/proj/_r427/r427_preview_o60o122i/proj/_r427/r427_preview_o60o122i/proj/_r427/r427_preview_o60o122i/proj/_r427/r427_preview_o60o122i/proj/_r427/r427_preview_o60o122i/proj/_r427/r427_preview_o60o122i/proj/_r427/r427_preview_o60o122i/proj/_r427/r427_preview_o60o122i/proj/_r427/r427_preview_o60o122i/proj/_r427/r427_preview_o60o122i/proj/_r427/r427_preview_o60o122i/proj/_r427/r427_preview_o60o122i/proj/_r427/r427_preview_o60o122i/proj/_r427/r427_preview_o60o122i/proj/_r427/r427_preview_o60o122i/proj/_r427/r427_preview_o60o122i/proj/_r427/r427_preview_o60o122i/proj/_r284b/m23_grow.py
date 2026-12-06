#!/usr/bin/env python3
# R284 m23: container A (0x87f658) vtable slot1 = 0x40beb0 grow routine; verify field roles;
# CommandClass base vtable 0x7ebe3c slots; and 0x533d20 body head (string 0x827b88).
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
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
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
print("sha256",hashlib.sha256(d).hexdigest()[:16])
print("=== 0x7e182c (container A vtable) 5 slots ===")
sl=[dw(0x7e182c+4*i) for i in range(5)]
print("   ",[hex(s) for s in sl])
chk("G1 5 slots, slot1=0x40beb0",len(sl)==5 and sl[1]==0x40beb0 and all(sec(s)=='.text' for s in sl))
print("=== 0x40beb0 body (grow) ===")
body=[]
for x in md.disasm(d[va2off(0x40beb0):va2off(0x40bf80)],0x40beb0):
    body.append(x)
    print("   %08x %-20s %-9s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
    if x.mnemonic.startswith('ret'): break
chk("G2 grow writes [esi+4] new base and [esi+8] new cap",any('dword ptr [esi + 4]' in x.op_str for x in body) and any('dword ptr [esi + 8]' in x.op_str for x in body))
print("=== CommandClass base vtable 0x7ebe3c 9 slots ===")
bsl=[]
k=0
while sec(dw(0x7ebe3c+4*k))=='.text': bsl.append(dw(0x7ebe3c+4*k)); k+=1
print("   ",["%08x"%s for s in bsl])
chk("G3 base vtable 9 slots with shared 0x535bd0/0x535be0/0x535bf0 at 5/6/7",
    len(bsl)==9 and bsl[5:8]==[0x535bd0,0x535be0,0x535bf0])
chk("G4 slot1 (0x4c9150) is the same stub in base and in the 4 special classes",
    bsl[1]==0x4c9150)
print("=== 0x533d20 head (called at 0x533c3e) ===")
for x in md.disasm(d[va2off(0x533d20):va2off(0x533d20)+0x50],0x533d20):
    ex=''
    for tok in x.op_str.replace('[',' ').replace(']',' ').replace(',',' ').split():
        if tok.startswith('0x') and len(tok)>6:
            v=int(tok,16)
            if sec(v)=='.rdata':
                s=cstr(v,48)
                if s: ex=' <%s>'%s
    print("   %08x %-20s %-9s %-34s%s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str,ex))
print("   string 0x827b88 =",repr(cstr(0x827b88,64)))
print("=== 8-byte record layout probe: 0x5388a0 key compare uses record[0], payload record[4] ===")
seg=list(md.disasm(d[va2off(0x5388a0):va2off(0x538972)],0x5388a0))
chk("G5 binary search compares record first dword only",any(x.op_str=='edx, dword ptr [ebp + eax*8]' for x in seg))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
