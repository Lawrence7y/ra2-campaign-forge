# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def win(lo,hi):
    o=P.r2o(lo); print('### [0x%x,0x%x)'%(lo,hi))
    for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
        print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
win(0x511850,0x5118a0)
win(0x511ee0,0x511f60)
win(0x5137ae,0x5137cb)
win(0x5138ce,0x5138ea)
