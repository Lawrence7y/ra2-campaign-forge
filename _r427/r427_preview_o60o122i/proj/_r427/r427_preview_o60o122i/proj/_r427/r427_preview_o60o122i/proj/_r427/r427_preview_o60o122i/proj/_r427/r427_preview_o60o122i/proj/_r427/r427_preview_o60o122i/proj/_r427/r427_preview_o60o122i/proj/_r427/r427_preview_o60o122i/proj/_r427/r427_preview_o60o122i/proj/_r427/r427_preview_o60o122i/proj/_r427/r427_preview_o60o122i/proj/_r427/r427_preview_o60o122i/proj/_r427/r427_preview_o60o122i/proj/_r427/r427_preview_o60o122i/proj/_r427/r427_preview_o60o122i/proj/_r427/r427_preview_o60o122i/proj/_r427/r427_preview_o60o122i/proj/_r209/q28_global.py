# -*- coding: utf-8 -*-
"""0x8b4120 / 0xa83c98 两个全局容器的 vtable 与元素类型对照 + 0x7258d0 前 40 条。"""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rtti(vt):
    col=P.dw(vt-4)
    if not col: return None
    td=P.dw(col+0xc)
    if not td: return None
    nm=P.dw(td+8)
    s=P.cstr(nm) if nm else None
    return s.decode('latin1') if s else None
print('=== global containers ===')
for g in (0x8b4120,0xa83c98):
    vt=P.dw(g) or 0
    print('0x%x vfptr=0x%x %s rtti=%s items=0x%x cap=0x%x cnt=0x%x growth=0x%x'%(
        g,vt,P.where(vt),rtti(vt),P.dw(g+4) or 0,P.dw(g+8) or 0,P.dw(g+0x10) or 0,P.dw(g+0x14) or 0))
    print('   +0xc=0x%x +0xd=0x%x'%(P.RAW[P.r2o(g+0xc)] if P.r2o(g+0xc) else -1, P.RAW[P.r2o(g+0xd)] if P.r2o(g+0xd) else -1))
print('=== 0x7258d0 head 40 ===')
o=P.r2o(0x7258d0); n=0
for i in md.disasm(P.RAW[o:o+0x100],0x7258d0):
    print('  %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); n+=1
    if n>=40: break
