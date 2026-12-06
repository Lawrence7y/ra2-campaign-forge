# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
def nm(td):
    s=P.cstr(td+8,200) if P.r2o(td+8) else None
    return s.decode('latin1') if s else None
def chain(addr):
    col=P.dw(addr-4) or 0
    td=P.dw(col) or 0; md_=P.dw(col+4) or 0; chd=P.dw(col+0x10) or 0
    out=['vt=0x%x col=0x%x mdisp=0x%x td=0x%x name=%s'%(addr,col,md_,td,nm(td) if P.r2o(td) else None)]
    if chd and P.r2o(chd):
        nb=P.dw(chd+8) or 0; arr=P.dw(chd+0xc) or 0
        out.append('  chd=0x%x sig=0x%x numBase=%d arr=0x%x'%(chd,P.dw(chd) or 0,nb,arr))
        for k in range(min(nb,12)):
            if not P.r2o(arr+4*k): break
            bcd=P.dw(arr+4*k) or 0
            bt=P.dw(bcd) or 0
            bm=P.dw(bcd+4) or 0
            out.append('    base[%d] bcd=0x%x disp=%d td=0x%x %s'%(k,bcd,bm,bt,nm(bt) if P.r2o(bt) else None))
    return '\n'.join(out)
for a in (0x7eab58,0x7eab3c,0x7eab34,0x7eab2c,0x7eac28,0x7eac48,0x7eac68,0x7eac08,0x7eabe8,0x7eabc8,0x7ea064,0x7ea084,0x7f47d0):
    print(chain(a))
