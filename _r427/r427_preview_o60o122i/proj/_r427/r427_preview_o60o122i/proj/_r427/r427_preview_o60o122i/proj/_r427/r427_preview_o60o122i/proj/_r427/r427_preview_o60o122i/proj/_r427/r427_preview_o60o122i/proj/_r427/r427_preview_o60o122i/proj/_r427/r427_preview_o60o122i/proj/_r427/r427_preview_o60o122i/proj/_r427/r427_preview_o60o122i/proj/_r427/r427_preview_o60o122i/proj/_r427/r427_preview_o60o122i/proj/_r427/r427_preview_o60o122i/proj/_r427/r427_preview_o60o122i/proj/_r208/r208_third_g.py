# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('bytes 0x720700..0x720770:',P.RAW[P.r2o(0x720700):P.r2o(0x720770)].hex())
print('\ndetail decode from 0x720700:')
for i in md.disasm(P.RAW[P.r2o(0x720700):P.r2o(0x720760)],0x720700):
    print('  %x  %-8s %-40s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
