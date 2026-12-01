#!/usr/bin/env python3
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
TEXT=B[TOFF:TOFF+TVS]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def show(a0,a1,label):
    print('=== %s %08x..%08x ==='%(label,a0,a1))
    o=sec_of(a0)[1]
    for i in md.disasm(B[o:o+(a1-a0)],a0):
        print('  %08x  %-22s %-7s %s'%(i.address,' '.join('%02x'%x for x in i.bytes),i.mnemonic,i.op_str))
show(0x6d0200,0x6d0290,'[A] 0x6d0239 lea eax,[esi+0x5518] context')
print()
show(0x6d0360,0x6d03a0,'[B] 0x6d0382 mov [ebp+0x5520],0 context')
print()
print('=== [C] vtable @0x7edfac 32 dwords ===')
o=sec_of(0x7edfac)[1]
vs=[struct.unpack_from('<I',B,o+4*i)[0] for i in range(32)]
for i in range(0,32,4):
    print('  slot %2d: %s'%(i,' '.join('%08x'%v for v in vs[i:i+4])))
print()
print('=== [D] 0xa8ed84 write sites (.text imm) ===')
cnt=0
pat=struct.pack('<I',0xa8ed84)
for sec,base,vsz,raw,rsz in [('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.data',0x812000,0x367be4,0x412000,0x6c000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000)]:
    b=B[raw:raw+rsz]; i=b.find(pat)
    while i>=0:
        cnt+=1
        if cnt<=40: print('  %s %08x'%(sec,base+i))
        i=b.find(pat,i+1)
print('  total=%d'%cnt)
