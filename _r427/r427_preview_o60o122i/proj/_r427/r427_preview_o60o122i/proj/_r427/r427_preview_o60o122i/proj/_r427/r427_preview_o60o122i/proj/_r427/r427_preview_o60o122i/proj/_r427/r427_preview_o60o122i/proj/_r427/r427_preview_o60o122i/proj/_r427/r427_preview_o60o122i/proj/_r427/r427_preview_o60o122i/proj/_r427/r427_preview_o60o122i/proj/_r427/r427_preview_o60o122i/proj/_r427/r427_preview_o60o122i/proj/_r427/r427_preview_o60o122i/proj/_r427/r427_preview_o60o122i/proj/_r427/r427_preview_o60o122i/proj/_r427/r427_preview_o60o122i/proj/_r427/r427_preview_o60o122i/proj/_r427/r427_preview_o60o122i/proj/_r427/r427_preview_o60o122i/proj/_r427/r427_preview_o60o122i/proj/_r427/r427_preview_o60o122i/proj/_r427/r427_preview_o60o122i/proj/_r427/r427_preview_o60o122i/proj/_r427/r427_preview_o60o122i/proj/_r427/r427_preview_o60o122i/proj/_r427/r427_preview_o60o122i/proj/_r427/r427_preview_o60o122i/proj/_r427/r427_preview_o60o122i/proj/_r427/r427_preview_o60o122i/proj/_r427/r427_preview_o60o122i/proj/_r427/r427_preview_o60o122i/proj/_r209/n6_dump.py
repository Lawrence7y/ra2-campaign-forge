# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for name,a,cap,lo,hi in (('LOADER',0x6f1090,0x1600,0x6f1130,0x6f1220),('WRITER',0x6f1550,0x1800,0x6f17c0,0x6f1861)):
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a))
    print('='*10,name)
    for i in ins:
        if lo<=i.address<hi:
            tgt=''
            import re
            for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
                s=P.cstr(int(tok,16))
                if s: tgt=' ; "%s"'%s.decode('latin1')
            print('%04x %-22s %-38s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,tgt))
