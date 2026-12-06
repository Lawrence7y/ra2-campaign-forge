# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dump(lo,hi,tag):
    print('\n=== %s [%x,%x) ==='%(tag,lo,hi))
    n=0
    for i in md.disasm(P.RAW[P.r2o(lo):P.r2o(hi)],lo):
        print('  %x  %-9s %-44s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex())); n+=1
    print('  insn=',n)
dump(0x408080,0x4080a0,'0x408080')
dump(0x6f1370,0x6f1490,'0x6f1370..0x6f1490 (+0xf4/+0xf5 write ctx)')
