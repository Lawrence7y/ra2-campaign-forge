# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def win(lo,hi):
    b=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+(hi-lo)],lo))
    for i in b: print('  0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== around 0x52ba60..0x52bad0 (writers of 0xa8b230)')
win(0x52ba60,0x52bac8)
print('== around 0x6beb50..0x6beb95')
win(0x6beb50,0x6beb95)
