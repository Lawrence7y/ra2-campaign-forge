# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
def backfn(a,lim=0x300):
    lo=max(T['lo'],a-lim)
    for k in range(a,lo,-1):
        o=r2o(k-1)
        if o is None: continue
        b=RAW[k-1]
        if b in (0xc3,0xcc) or (b==0xc2):
            return k
        # padding run of 0x90
    return lo
print('== enclosing function of MouseClass write 0x40d1b2 ==')
lo=backfn(0x40d1b2); print('   candidate start 0x%x'%lo)
for k in md.disasm(RAW[r2o(lo):r2o(lo)+0x120],lo):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
