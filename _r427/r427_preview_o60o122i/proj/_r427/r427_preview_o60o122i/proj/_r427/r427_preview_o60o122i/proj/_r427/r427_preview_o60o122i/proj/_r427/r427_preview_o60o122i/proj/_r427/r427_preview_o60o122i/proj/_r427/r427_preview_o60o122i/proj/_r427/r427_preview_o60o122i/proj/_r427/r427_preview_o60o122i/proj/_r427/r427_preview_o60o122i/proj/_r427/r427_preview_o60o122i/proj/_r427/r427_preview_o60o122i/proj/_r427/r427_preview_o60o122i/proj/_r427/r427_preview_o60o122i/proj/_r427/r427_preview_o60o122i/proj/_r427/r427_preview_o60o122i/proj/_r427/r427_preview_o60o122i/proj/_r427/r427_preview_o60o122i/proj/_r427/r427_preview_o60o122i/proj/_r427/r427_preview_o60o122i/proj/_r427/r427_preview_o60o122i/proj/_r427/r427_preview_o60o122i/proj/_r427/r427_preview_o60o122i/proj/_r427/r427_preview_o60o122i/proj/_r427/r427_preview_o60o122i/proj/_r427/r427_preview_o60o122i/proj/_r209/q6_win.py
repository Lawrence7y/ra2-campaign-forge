# -*- coding: utf-8 -*-
import sys
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def win(lo,hi):
    o=P.r2o(lo)
    print('### window [0x%x,0x%x)'%(lo,hi))
    for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
        print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
win(0x511d90,0x511e30)
win(0x67bbc0,0x67bc70)
win(0x512010,0x512090)
win(0x66f860,0x66f8c0)
