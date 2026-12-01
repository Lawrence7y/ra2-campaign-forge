#!/usr/bin/env python3
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def show(a0,n,label):
    print('=== %s 0x%x ==='%(label,a0))
    o=sec_of(a0)[1]
    c=0
    for i in md.disasm(B[o:o+n],a0):
        print('  %08x  %-22s %-7s %s'%(i.address,' '.join('%02x'%x for x in i.bytes),i.mnemonic,i.op_str))
        c+=1
        if i.mnemonic in ('ret','jmp') and c>3: break
        if c>45: break
show(0x637060,0x120,'callee 0x637060')
print()
show(0x6d0215,0x40,'tail 0x6d0215..0x6d0255')
print()
# byte before 0x6cfe20 to confirm boundary
o=sec_of(0x6cfe20)[1]
print('bytes 0x6cfe10..0x6cfe30:', ' '.join('%02x'%x for x in B[o-16:o+16]))
print()
# callers of 0x6cfe20 and of 0x7edfb4 (primary vtable of TabClass)
TEXT=B[TOFF:TOFF+TVS]
def callers(tgt):
    out=[]
    for i in range(len(TEXT)-5):
        if TEXT[i]==0xE8:
            r=struct.unpack_from('<i',TEXT,i+1)[0]
            if (TB+i+5+r)&0xffffffff==tgt: out.append(TB+i)
    return out
print('callers of 0x6cfe20:', ['0x%x'%c for c in callers(0x6cfe20)])
print('callers of 0x637060:', ['0x%x'%c for c in callers(0x637060)][:20], 'count=%d'%len(callers(0x637060)))
