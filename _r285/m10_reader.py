#!/usr/bin/env python3
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def show(a0,n,label):
    print('=== %s 0x%x..0x%x ==='%(label,a0,a0+n))
    o=sec_of(a0)[1]
    for i in md.disasm(B[o:o+n],a0):
        print('  %08x  %-22s %-7s %s'%(i.address,' '.join('%02x'%x for x in i.bytes),i.mnemonic,i.op_str))
show(0x6379c0,0x70,'reader1 around 0x6379ec')
print()
show(0x637a40,0x80,'reader2 around 0x637a80')
