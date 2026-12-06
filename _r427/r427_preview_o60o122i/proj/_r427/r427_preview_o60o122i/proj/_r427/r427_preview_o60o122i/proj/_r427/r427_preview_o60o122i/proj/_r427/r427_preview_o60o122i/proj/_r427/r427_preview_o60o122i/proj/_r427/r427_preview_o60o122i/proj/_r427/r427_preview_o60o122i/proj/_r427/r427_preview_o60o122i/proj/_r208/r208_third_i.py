# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('what(0x87e724..) :',[ (hex(a),P.where(a)) for a in (0x87e724,0x87e740,0xb1d4cc,0xb1d4d8,0xb1d480,0xabf228,0x889f64)])
b=list(md.disasm(P.RAW[P.r2o(0x407860):P.r2o(0x4079bb)],0x407860))
print('\n=== 0x407860 : %d insn ==='%len(b))
for i in b: print('  %x  %-9s %-44s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
