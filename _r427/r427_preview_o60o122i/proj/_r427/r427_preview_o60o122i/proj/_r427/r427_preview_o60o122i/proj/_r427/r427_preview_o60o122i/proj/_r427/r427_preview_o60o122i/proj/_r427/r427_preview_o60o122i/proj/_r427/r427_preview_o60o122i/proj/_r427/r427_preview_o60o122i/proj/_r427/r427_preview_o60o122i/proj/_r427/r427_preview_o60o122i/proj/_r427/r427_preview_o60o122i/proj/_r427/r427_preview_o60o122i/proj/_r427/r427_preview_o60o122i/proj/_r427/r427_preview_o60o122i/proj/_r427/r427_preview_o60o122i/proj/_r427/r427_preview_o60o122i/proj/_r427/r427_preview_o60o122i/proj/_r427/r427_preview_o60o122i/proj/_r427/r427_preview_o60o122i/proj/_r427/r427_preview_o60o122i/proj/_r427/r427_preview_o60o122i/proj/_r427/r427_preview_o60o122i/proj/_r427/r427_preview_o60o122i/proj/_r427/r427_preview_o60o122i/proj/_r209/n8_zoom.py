# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
a=0x6f1090; ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x1600],a))
def dump(lo,hi,ttl):
    print('---',ttl)
    for i in ins:
        if lo<=i.address<hi:
            s=''
            for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
                c=P.cstr(int(tok,16))
                if c: s=' ; "%s"'%c.decode('latin1')
            print('%04x %-22s %-40s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
dump(0x6f1090,0x6f1130,'loader head (VeteranLevel area)')
dump(0x6f1300,0x6f1365,'Tag area')
dump(0x6f1500,0x6f1542,'loader tail')
print('--- sink ret immediates ---')
for t in (0x529560,0x5275c0,0x528660,0x5295f0,0x5276d0,0x528a10,0x475540,0x475610,0x691c00,0x6e85f0,0x410b90,0x510f60):
    b=list(md.disasm(P.RAW[P.r2o(t):P.r2o(t)+0x90],t))
    r=[(hex(i.address),i.bytes.hex(),i.op_str) for i in b if i.mnemonic.startswith('ret')][:3]
    print('  0x%x head=%s ... rets=%s'%(t,b[0].mnemonic+' '+b[0].op_str,r))
