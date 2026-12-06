# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
# 1) 0x6f1090 是否在 0x7f47d0 表槽内
print('=== vtable 0x7f47d0 前 30 槽 ===')
for i in range(30):
    v=P.dw(0x7f47d0+4*i)
    print('  slot[%2d] = %#x'%(i,v))
# 2) 0x6f1090 前面部分 key 映射
print('\n=== 0x6f12e0..0x6f1390 decode ===')
for i in md.disasm(P.RAW[P.r2o(0x6f12e0):P.r2o(0x6f1392)],0x6f12e0):
    print('  %x  %-9s %-44s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
# 3) 相关键串
print('\n=== 键串 ===')
for a in (0x842fc8,0x842fc6,0x842ffc,0x842fe4,0x81a7ec,0x842f98,0x81728c,0x817244,0x844750,0x844760):
    print('  %#x = %r'%(a,P.cstr(a)))
# 4) .data 0x842f80..0x842f80+0xb0 raw
print('\n0x842f80..0x843020:',P.RAW[P.r2o(0x842f80):P.r2o(0x843020)])
