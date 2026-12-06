# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for lo,hi,lab in ((0x6f1f60,0x6f20c8,'pre-0x6f20c0 body incl 0x6f2093'),):
    print('== %s =='%lab)
    for i in md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+(hi-lo)],lo):
        print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
