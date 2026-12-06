import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
ins=list(md.disasm(P.RAW[P.r2o(0x6f1090):P.r2o(0x6f1090)+0x500],0x6f1090))
for i in ins:
    if 0x6f10d0<=i.address<0x6f1120:
        print('  %04x %-24s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
