# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a,ttl,cap in ((0x763610,'ENC 0x763610',0x90),(0x763690,'DEC 0x763690',0xa0)):
    print('='*10,ttl)
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a))
    for i in ins:
        if i.address>a+cap-8: break
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-24s %-40s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
