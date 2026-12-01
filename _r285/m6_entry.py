#!/usr/bin/env python3
# R285 m6: entry of the 0x6d0233 "this-adjust + call 0x637060" function
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def entry_back(va, lo_lim=0x4000):
    o=sec_of(va)[1]; j=o-1; lo=max(0,o-lo_lim)
    while j>lo:
        b=B[j]
        if b in (0xc3,0xcc,0xc2,0xcb):
            k=j+1
            while k<o and B[k] in (0xcc,0x90): k+=1
            return TB+(k-TOFF)
        j-=1
    return None
for t in (0x6d0239,0x6d0382,0x6d0513,0x6d0997,0x6d0bbe,0x6d0edd):
    print('entry(%08x) = %s'%(t, ('0x%x'%entry_back(t)) if entry_back(t) else 'None'))
print()
e=entry_back(0x6d0239)
print('=== function containing 0x6d0233..0x6d0241, from 0x%x ==='%e)
o=sec_of(e)[1]
n=0
for i in md.disasm(B[o:o+0x200],e):
    print('  %08x  %-20s %-7s %s'%(i.address,' '.join('%02x'%x for x in i.bytes),i.mnemonic,i.op_str))
    if i.mnemonic=='ret': break
    n+=1
    if n>60: break
