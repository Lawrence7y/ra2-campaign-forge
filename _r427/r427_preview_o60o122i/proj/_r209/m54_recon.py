# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rtti(vt):
    col=P.dw(vt-4)
    out={'col':col}
    if col and P.where(col) in ('rdata','data','text'):
        out['col_sig']=P.dw(col)
        td=P.dw(col+0xc)
        out['td']=td
        if td:
            out['td_name_ptr']=P.dw(td+0xc)
            nm=P.cstr(P.dw(td+0xc) or 0,200) if P.dw(td+0xc) else None
            out['td_name']=nm
    return out
for vt in (0x7e4db8,0x7e4dd8,0x7eac28,0x7eac48,0x7eac68):
    print('VT',hex(vt),P.where(vt),rtti(vt))
    for i in range(0,10):
        v=P.dw(vt+4*i)
        print('   slot[%d]'%i, hex(v) if v is not None else None, P.where(v) if v else '')
