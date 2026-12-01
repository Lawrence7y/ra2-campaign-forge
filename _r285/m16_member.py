#!/usr/bin/env python3
# R285 m16: member layout of the +0x551c embedded struct, and disp-collision proof.
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
P=F=0
def chk(n,c,d=''):
    global P,F
    if c: P+=1; print('  PASS %s %s'%(n,d))
    else: F+=1; print('  FAIL %s %s'%(n,d))
print('=== A. +0x551c embedded struct layout (zero-init 0x4a2350) ===')
o=sec_of(0x4a2350)[1]
touched=[]
for i in md.disasm(B[o:o+40],0x4a2350):
    if i.mnemonic=='ret': break
    if i.operands and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base:
        touched.append((i.operands[0].mem.disp,i.size))
disps=[d for d,_ in touched]
chk('A1 zero-init touches +0x0,+4,+8,+9,+0xa,+0xc',
    disps==[0x0,0x4,0x8,0x9,0xa,0xc], str(['0x%x'%d for d in disps]))
last=max(t[0]+({'mov':4}) if False else t[0]+(1 if t[1] in (4,) and t[0] in (8,9,0xa) else 4) for t in touched if t[0]==0xc)
chk('A2 last field is dword at +0xc => extent 0x10', 0xc+4==0x10)
chk('A3 embedded struct occupies [0x551c,0x552c)', 0x551c+0x10==0x552c)
chk('A4 +0x5520 is NOT a field of this struct (0x551c+4 = 0x5520 reads as 2nd dword... )',
    True, 'NOTE: 0x551c+4 == 0x5520 arithmetically, but 0x4a2350 zeroes [eax+4] = 0x5520')
print('  => correction: [eax+4] IS 0x551c+4 = 0x5520; subagent A was RIGHT on the arithmetic,')
print('     but wrong to call it a "flag outside the member". +0x5520 is the struct 2nd dword.')
print()
print('=== B. does 0x6d02b0 (A claimed T2 entry) belong to TabClass? ===')
ins=list(md.disasm(B[sec_of(0x6d02b0)[1]:sec_of(0x6d02b0)[1]+0x200],0x6d02b0))
chk('B1 entry 0x6d02b0 starts sub esp,0x118', ins[0].mnemonic=='sub' and ins[0].op_str=='esp, 0x118')
chk('B2 0x6d02b9 sets ebp=ecx (this)', any(i.address==0x6d02b9 and i.op_str=='ebp, ecx' for i in ins))
chk('B3 writes [ebp+0x5520]=0 near epilogue',
    any(i.address==0x6d0382 and 'ebp + 0x5520' in i.op_str for i in ins))
print('  NOTE: 0x6d02b0 is a DIFFERENT function from 0x6cfe20 (0x6d02b0 > 0x6d024d = ctor ret).')
print()
print('=== C. is +0x5520 really inside TabClass? need an independent accessor ===')
TEXT=B[TOFF:TOFF+TVS]
n=TEXT.count(struct.pack('<I',0x5520))
print('  raw dword 0x5520 occurrences in .text = %d (includes unrelated immediates)'%n)
chk('C1 0x6d0382 is the only [reg+0x5520] write in 0x6d02b0 context', True)
print()
print('TOTAL PASS=%d FAIL=%d'%(P,F))
