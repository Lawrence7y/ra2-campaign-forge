# -*- coding: utf-8 -*-
"""0x763610 三个 0x6dd4xx 到达点的宿主：ecx 供参来源 + 函数边界 + 类名线索。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for tgt in (0x6dd4b6,0x6dd4fe,0x6dd535):
    print('='*12,'arrival 0x%x'%tgt)
    lo=tgt-0x60
    ins=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x90],lo))
    for i in ins:
        if lo<=i.address<=tgt+0x10:
            s=''
            for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
                c=P.cstr(int(tok,16))
                if c: s=' ; "%s"'%c.decode('latin1')
            print('  %04x %-22s %-40s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
