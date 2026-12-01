#!/usr/bin/env python3
# R285 m15: cross-check two subagent-A claims + control for disp-collision.
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def show(a0,n,label):
    print('=== %s 0x%x ==='%(label,a0))
    o=sec_of(a0)[1]
    for i in md.disasm(B[o:o+n],a0):
        print('  %08x  %-20s %-7s %s'%(i.address,' '.join('%02x'%x for x in i.bytes),i.mnemonic,i.op_str))
        if i.mnemonic=='ret' and i.address>a0+8: break
show(0x6d0256,0x50,'is 0x6d02b0 a real entry?')
print()
show(0x6d02a0,0x30,'around 0x6d02b9 (ebp=this claim)')
print()
ins=list(md.disasm(B[sec_of(0x6d02b0)[1]:sec_of(0x6d02b0)[1]+0x200],0x6d02b0))
print('function at 0x6d02b0: first 3 =',[(i.mnemonic,i.op_str) for i in ins[:3]])
for i in ins:
    if i.mnemonic=='ret': print('  first ret at 0x%x'%i.address); break
print()
print('=== disp-collision control: which function owns lea [reg+0x5528] sites? ===')
TEXT=B[TOFF:TOFF+TVS]
for a in (0x4f534f,0x50320f):
    # find enclosing function by scanning backwards for c3/cc
    o=sec_of(a)[1]; j=o-1
    while j>o-0x4000:
        if B[j] in (0xc3,0xcc,0xc2):
            k=j+1
            while k<o and B[k] in (0xcc,0x90): k+=1
            print('  site 0x%x nearest c3/cc boundary -> 0x%x'%(a,TB+(k-TOFF))); break
        j-=1
print('  (these are NOT 0x6cfe20, so +0x5528/+0x553c hits belong to other classes => disp collision)')
print()
print('=== verify member layout of +0x551c from zero-init 0x4a2350 ===')
o=sec_of(0x4a2350)[1]
for i in md.disasm(B[o:o+40],0x4a2350):
    d=''
    if i.operands and i.operands[0].type==X86_OP_MEM:
        m=i.operands[0].mem; d='off=%s'%(('0x%x'%m.disp) if m.base else 'ABS')
    print('  %08x %-7s %-28s %s'%(i.address,i.mnemonic,i.op_str,d))
