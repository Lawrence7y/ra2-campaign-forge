# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a in (0x844750,0x844760,0x81626c,0x842f98,0x889f64):
    print('cstr %#x = %r sec=%s'%(a,P.cstr(a),P.where(a)))
print('data dwords:')
for a in (0x87e724,0x87e728,0x87e72c,0x87e734,0x87e738,0x87e740,0x87e744,0x87e748,0x87e74c,0x87e750,0x87e754,0x87e758):
    v=P.dw(a); print('  [%#x] = %s'%(a,hex(v) if v is not None else None))
print()
print('=== 0x407860 (full) ===')
o=P.r2o(0x407860)
for i in md.disasm(P.RAW[o:o+0x200],0x407860):
    print('  %x  %-8s %-42s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
    if i.mnemonic.startswith('ret'): break
