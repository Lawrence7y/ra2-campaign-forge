# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dump(a,cap,lo,hi,ttl):
    print('---',ttl)
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a))
    for i in ins:
        if lo<=i.address<hi:
            s=''
            for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
                c=P.cstr(int(tok,16))
                if c: s=' ; "%s"'%c.decode('latin1')
            print('%04x %-24s %-42s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
dump(0x510f60,0x60,0x510f60,0x510fc0,'0x510f60 (loader house-valid gate)')
dump(0x475540,0x60,0x475540,0x4755a0,'0x475540 (INI read house)')
dump(0x475610,0x120,0x475610,0x4756d0,'0x475610 (INI write house)')
dump(0x410b90,0xa0,0x410b90,0x410c30,'0x410b90 (loader gate)')
dump(0x410a60,0x90,0x410a60,0x410af0,'0x410a60')
dump(0x526b00,0x90,0x526b00,0x526b90,'0x526b00')
print('--- reader rets full ---')
for t in (0x528a10,0x5276d0,0x5295f0,0x528660,0x529560,0x5275c0):
    ins=list(md.disasm(P.RAW[P.r2o(t):P.r2o(t)+0x400],t))
    rts=[(hex(i.address),i.bytes.hex(),i.op_str) for i in ins if i.mnemonic.startswith('ret')][:5]
    print('  0x%x rets=%s'%(t,rts))
