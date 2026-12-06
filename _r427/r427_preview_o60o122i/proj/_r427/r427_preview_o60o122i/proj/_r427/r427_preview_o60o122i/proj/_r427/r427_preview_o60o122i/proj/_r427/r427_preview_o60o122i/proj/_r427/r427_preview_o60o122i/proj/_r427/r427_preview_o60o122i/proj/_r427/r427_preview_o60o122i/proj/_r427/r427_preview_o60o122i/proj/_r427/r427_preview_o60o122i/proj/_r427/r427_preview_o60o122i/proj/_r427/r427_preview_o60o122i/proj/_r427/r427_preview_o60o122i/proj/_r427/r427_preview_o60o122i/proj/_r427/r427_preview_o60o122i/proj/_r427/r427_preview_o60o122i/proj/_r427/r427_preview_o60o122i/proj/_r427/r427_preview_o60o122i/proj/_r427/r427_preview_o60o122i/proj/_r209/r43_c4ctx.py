# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for lo,n in ((0x6f10b0,0x70),(0x6f1550,0x40)):
    print('== 0x%x =='%lo)
    for i in md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+n],lo):
        print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
