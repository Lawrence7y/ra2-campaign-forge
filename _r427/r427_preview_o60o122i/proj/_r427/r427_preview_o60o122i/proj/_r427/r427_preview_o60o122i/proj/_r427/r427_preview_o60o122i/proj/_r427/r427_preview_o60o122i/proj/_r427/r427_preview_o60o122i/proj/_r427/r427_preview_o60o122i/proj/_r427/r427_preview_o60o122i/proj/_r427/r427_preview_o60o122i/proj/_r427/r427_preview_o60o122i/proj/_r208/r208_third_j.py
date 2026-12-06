# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('0x8162c8 =',P.cstr(0x8162c8),'| 0x8162a0.. =',P.RAW[P.r2o(0x8162a0):P.r2o(0x8162e0)])
print('0x87e7f8/0x87e810 sec:',P.where(0x87e7f8),P.where(0x87e810))
def body(a,cap=3000):
    out=[]
    for i in md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap*8],a):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
for n,a in (('0x407b40',0x407b40),('0x407b50',0x407b50),('0x407440',0x407440),('0x4036c0',0x4036c0),('0x4087f0',0x4087f0)):
    b=body(a)
    print('\n=== %s : %d insn span [%x,%x) ==='%(n,len(b),b[0].address,b[-1].address+b[-1].size))
    for i in b: print('  %x  %-9s %s'%(i.address,i.mnemonic,i.op_str))
# 0x5bc8cd 宿主
print('\n--- 0x5bc880..0x5bc8f0 decode ---')
for i in md.disasm(P.RAW[P.r2o(0x5bc880):P.r2o(0x5bc8f0)],0x5bc880):
    print('  %x  %-9s %s'%(i.address,i.mnemonic,i.op_str))
