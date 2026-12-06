# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo=0x6dd2a0
ins=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x200],lo))
for i in ins:
    if 0x6dd2a0<=i.address<0x6dd390:
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-24s %-44s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
