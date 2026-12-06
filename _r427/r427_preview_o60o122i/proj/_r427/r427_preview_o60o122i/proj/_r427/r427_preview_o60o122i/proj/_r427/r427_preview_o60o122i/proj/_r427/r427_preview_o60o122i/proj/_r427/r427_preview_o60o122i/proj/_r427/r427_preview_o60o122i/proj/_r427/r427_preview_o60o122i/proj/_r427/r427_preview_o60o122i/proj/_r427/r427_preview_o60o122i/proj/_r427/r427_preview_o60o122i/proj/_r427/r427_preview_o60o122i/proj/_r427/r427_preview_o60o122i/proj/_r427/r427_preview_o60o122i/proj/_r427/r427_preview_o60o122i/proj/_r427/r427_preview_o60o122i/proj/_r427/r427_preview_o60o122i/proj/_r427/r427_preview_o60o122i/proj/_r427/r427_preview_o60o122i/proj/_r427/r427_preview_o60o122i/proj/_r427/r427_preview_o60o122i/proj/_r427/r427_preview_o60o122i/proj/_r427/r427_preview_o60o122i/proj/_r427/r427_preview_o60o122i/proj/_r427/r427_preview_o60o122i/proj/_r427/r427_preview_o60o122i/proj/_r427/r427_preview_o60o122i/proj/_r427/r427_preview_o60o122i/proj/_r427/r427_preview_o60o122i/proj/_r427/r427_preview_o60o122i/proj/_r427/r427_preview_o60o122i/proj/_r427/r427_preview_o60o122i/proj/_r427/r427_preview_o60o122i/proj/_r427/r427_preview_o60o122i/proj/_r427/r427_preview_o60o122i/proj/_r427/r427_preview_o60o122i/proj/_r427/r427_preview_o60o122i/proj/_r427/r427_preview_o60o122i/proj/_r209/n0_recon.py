# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('text',hex(P.B['.text']['lo']),hex(P.B['.text']['hi_file']),'data',hex(P.B['.data']['lo']),hex(P.B['.data']['hi_file']),'rdata',hex(P.B['.rdata']['lo']),hex(P.B['.rdata']['hi_file']))
# vtable 0x7f47d0 slots
for i in range(20,32):
    print('slot[%d]'%i, hex(P.dw(0x7f47d0+4*i) or 0), P.where(P.dw(0x7f47d0+4*i)))
print('--- 0x6f1550 first 60 ins ---')
ins=list(md.disasm(P.RAW[P.r2o(0x6f1550):P.r2o(0x6f1550)+400],0x6f1550))
for k,i in enumerate(ins[:60]):
    print('%04x %-28s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
