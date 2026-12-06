# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo=0x511850
b=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x1000],lo))
n=0
for i in b:
    n+=1
    if i.mnemonic.startswith('ret'):
        print('first ret at 0x%x after %d ins: %s %s'%(i.address,n,i.mnemonic,i.op_str)); break
print('last decoded 0x%x'%b[-1].address)
# jcc/jmp leaving the block
for i in b:
    if i.mnemonic in ('jmp',) or i.mnemonic.startswith('j'):
        pass
print('== tail from 0x511c30 to first ret ==')
o=P.r2o(0x511c30)
for i in md.disasm(P.RAW[o:o+0x120],0x511c30):
    print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    if i.mnemonic.startswith('ret'): break
