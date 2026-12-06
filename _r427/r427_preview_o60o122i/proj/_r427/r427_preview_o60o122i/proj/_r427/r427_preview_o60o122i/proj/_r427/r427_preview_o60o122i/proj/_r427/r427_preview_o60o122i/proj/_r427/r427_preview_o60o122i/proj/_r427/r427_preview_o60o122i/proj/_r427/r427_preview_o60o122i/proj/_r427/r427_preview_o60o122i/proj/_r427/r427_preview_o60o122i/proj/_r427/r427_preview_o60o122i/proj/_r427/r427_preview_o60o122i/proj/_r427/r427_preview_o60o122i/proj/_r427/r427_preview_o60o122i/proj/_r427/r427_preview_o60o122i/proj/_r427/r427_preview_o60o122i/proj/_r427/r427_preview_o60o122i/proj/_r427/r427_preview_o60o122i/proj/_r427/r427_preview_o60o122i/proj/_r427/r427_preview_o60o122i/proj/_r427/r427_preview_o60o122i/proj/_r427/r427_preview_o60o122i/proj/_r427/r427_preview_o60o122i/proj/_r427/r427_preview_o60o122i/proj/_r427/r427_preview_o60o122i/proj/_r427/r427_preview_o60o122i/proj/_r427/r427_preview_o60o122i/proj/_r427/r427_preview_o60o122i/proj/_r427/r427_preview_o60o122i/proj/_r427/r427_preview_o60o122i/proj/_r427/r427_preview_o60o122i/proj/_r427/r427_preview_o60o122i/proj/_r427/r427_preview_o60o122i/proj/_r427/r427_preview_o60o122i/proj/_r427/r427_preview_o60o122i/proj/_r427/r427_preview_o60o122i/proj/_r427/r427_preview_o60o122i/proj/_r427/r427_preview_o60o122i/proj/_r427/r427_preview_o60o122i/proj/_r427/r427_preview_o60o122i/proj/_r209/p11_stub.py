# -*- coding: utf-8 -*-
"""0x40ffb0..0x410080 线性反汇编：判定 0x41001a 这类地址是否是 import thunk / stub。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo=0x40ffb0
for i in list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0xd8],lo)):
    print('  %04x %-24s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print('=== IAT around 0x7e14a4? print 0x7e1400..0x7e14f0 as ptrs with target')
for v in range(0x7e1400,0x7e14f0,4):
    d=struct.unpack_from('<I',P.RAW,P.r2o(v))[0]
    print('   0x%x = 0x%08x -> %s'%(v,d,P.sec_of(d)))
