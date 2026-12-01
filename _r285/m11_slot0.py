#!/usr/bin/env python3
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def vt(vtva,n=8):
    o=sec_of(vtva)[1]
    return [struct.unpack_from('<I',B,o+4*i)[0] for i in range(n)]
print('vtable 0x7e1fbc slot0..3:', ['0x%x'%v for v in vt(0x7e1fbc)])
print('vtable 0x7edfac slot0..3:', ['0x%x'%v for v in vt(0x7edfac)])
print()
def show(a0,n,label):
    print('=== %s 0x%x ==='%(label,a0))
    o=sec_of(a0)[1]
    for i in md.disasm(B[o:o+n],a0):
        print('  %08x  %-20s %-7s %s'%(i.address,' '.join('%02x'%x for x in i.bytes),i.mnemonic,i.op_str))
        if i.mnemonic in ('ret',): break
for v in vt(0x7e1fbc,1)+vt(0x7edfac,1):
    show(v,0x60,'slot0 0x%x'%v)
print()
show(0x692270,0x70,'caller of TabClass ctor 0x692293')
