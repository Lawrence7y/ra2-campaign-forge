# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a in (0x7c990e,0x7c97d3):
    print('\n=== %#x ==='%a)
    n=0
    for i in md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x60],a):
        print('  %x  %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
        if i.mnemonic.startswith('ret') or n>18: break
print('\n0x8162c0..0x8162f0:',P.RAW[P.r2o(0x8162c0):P.r2o(0x8162f0)])
print('len Audio Stream =',len(P.cstr(0x8162c8)))
